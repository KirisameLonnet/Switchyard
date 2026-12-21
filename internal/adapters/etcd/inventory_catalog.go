package etcd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const maxInventoryCatalogRecords = 16384
const maxInventoryCatalogBytes = 8 << 20

// ListInventoryCatalog reads each complete authority range in the transaction
// that compares current authorization. A range read also pins absence and
// concurrent inserts; separate per-row reads would not establish completeness.
func (s *Store) ListInventoryCatalog(ctx context.Context, q domain.InventoryCatalogQuery, actor string, fence domain.AuthFencePreconditions) (domain.InventoryCatalogView, error) {
	return s.listInventoryCatalog(ctx, q, actor, fence, nil)
}

// ListEgressCatalogWithRegistrations receives exact grants from the same
// authorization snapshot as fence. No additional resources are inferred.
func (s *Store) ListEgressCatalogWithRegistrations(ctx context.Context, q domain.InventoryCatalogQuery, actor string, fence domain.AuthFencePreconditions, access domain.ConsoleAccess) (domain.InventoryCatalogView, error) {
	if q.Kind != domain.InventoryCatalogEgresses || access.TenantID != q.TenantID {
		return domain.InventoryCatalogView{}, controller.ErrInvalidRequest
	}
	return s.listInventoryCatalog(ctx, q, actor, fence, &access)
}

func (s *Store) listInventoryCatalog(ctx context.Context, q domain.InventoryCatalogQuery, actor string, fence domain.AuthFencePreconditions, access *domain.ConsoleAccess) (domain.InventoryCatalogView, error) {
	var empty domain.InventoryCatalogView
	if s == nil || s.writer == nil || ctx == nil || !q.Valid() || !sandboxNodeID(actor) {
		return empty, controller.ErrInvalidRequest
	}
	if fence.TenantID != q.TenantID || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 || fence.EpochRevision == 0 ||
		fence.FenceRevision > math.MaxInt64 || fence.EpochRevision > math.MaxInt64 {
		return empty, controller.ErrAuthorizationUnknown
	}
	request := controller.AtomicCommit{TenantID: q.TenantID, ResourceID: q.AuthorizationResource(), ActorID: actor, AuthorizationFence: fence}
	keys := keysFor(s.root, request, 0, "")
	if q.Kind == domain.InventoryCatalogEgresses {
		return s.listInventoryEgresses(ctx, q, request, keys, access)
	}
	reads := []clientv3.Op{clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)}
	nodePrefix := s.root + "/tenants/" + component(q.TenantID) + "/nodes/" + component(q.NodeID) + "/namespaces/"
	subjectPrefix := s.root + "/tenants/" + component(q.TenantID) + "/inventory/ingress-subjects/"
	aliasPrefix := ingressSubjectAliasPrefix(s.root, q.TenantID)
	clientPrefix := s.root + "/tenants/" + component(q.TenantID) + "/inventory/registered-clients/"
	prefix := ""
	switch q.Kind {
	case domain.InventoryCatalogNodes:
		prefix = nodeEnrollmentPrefix(s.root, q.TenantID)
	case domain.InventoryCatalogInterfaces, domain.InventoryCatalogClients:
		prefix = nodePrefix
	case domain.InventoryCatalogSubjects:
		prefix = subjectPrefix
	}
	if prefix != "" {
		reads = append(reads, catalogRangeRead(prefix))
	}
	switch q.Kind {
	case domain.InventoryCatalogClients:
		reads = append(reads, catalogRangeRead(subjectPrefix), catalogRangeRead(clientPrefix), catalogRangeRead(aliasPrefix))
		reads = append(reads, catalogRangeRead(wireGuardCensusPrefix(s.root, q.TenantID)), catalogRangeRead(nodeEnrollmentPrefix(s.root, q.TenantID)))
	case domain.InventoryCatalogSubjects:
		reads = append(reads, catalogRangeRead(aliasPrefix), catalogRangeRead(nodePrefix), catalogRangeRead(clientPrefix))
	}
	enrollmentID, dynamicNode := strings.CutPrefix(q.NodeID, "node-")
	dynamicNode = dynamicNode && domain.ValidNodeEnrollmentID(enrollmentID) &&
		(q.Kind == domain.InventoryCatalogInterfaces || q.Kind == domain.InventoryCatalogClients || q.Kind == domain.InventoryCatalogSubjects)
	if dynamicNode {
		reads = append(reads, clientv3.OpGet(nodeEnrollmentKey(s.root, q.TenantID, enrollmentID)))
	}
	reply, err := s.txn(ctx).If(s.authConditions(keys, fence)...).Then(reads...).Commit()
	if err != nil || reply == nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	if len(reply.Responses) < 2 {
		return empty, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses[:2], 2)
	if err != nil || !validFence(rows[0], rows[1], request) {
		return empty, controller.ErrAuthorizationUnknown
	}
	view := domain.InventoryCatalogView{AuthorityEpoch: s.writer.head.Epoch, AuthorityGeneration: s.writer.head.Generation}
	if q.Kind == domain.InventoryCatalogNodes {
		seen := map[domain.NodeRecoveryScope]bool{}
		for _, signer := range append(append([]domain.NodeRecoverySigner{}, s.writer.head.RecoverySigners...), s.writer.head.RoutedSigners...) {
			if signer.Scope.TenantID == q.TenantID && !seen[signer.Scope] {
				view.Nodes = append(view.Nodes, signer.Scope)
				seen[signer.Scope] = true
			}
		}
		if len(reply.Responses) != 3 {
			return empty, controller.ErrOutcomeUnknown
		}
		enrolled := reply.Responses[2].GetResponseRange()
		if enrolled == nil || enrolled.More || len(enrolled.Kvs) > maxInventoryCatalogRecords {
			return empty, controller.ErrOutcomeUnknown
		}
		view.NodeDetails = make(map[domain.NodeRecoveryScope]domain.InventoryCatalogNodeDetails)
		totalBytes := 0
		now := time.Now()
		for _, row := range enrolled.Kvs {
			totalBytes += len(row.Key) + len(row.Value)
			if totalBytes > maxInventoryCatalogBytes {
				return empty, controller.ErrOutcomeUnknown
			}
			id := strings.TrimPrefix(string(row.Key), prefix)
			record, err := decodeNodeEnrollment(row, q.TenantID, id)
			if err != nil {
				return empty, err
			}
			if record.CurrentCertificate != nil && !record.Disabled && record.Authority == s.IdentityAuthority() {
				if !seen[record.Scope] {
					view.Nodes = append(view.Nodes, record.Scope)
					seen[record.Scope] = true
				}
				if _, exists := view.NodeDetails[record.Scope]; !exists {
					state := record.State(now)
					if state == "connected" {
						state = "registered"
					}
					view.NodeDetails[record.Scope] = domain.InventoryCatalogNodeDetails{
						Alias: record.Spec.Alias, Platform: record.Spec.Platform, ConnectionState: state,
					}
				}
			}
		}
		view.Complete = true
		return view, nil
	}
	if len(reply.Responses) != len(reads) || len(reads) < 3 {
		return empty, controller.ErrOutcomeUnknown
	}
	size := 0
	indexed, err := catalogRangeRows(reply.Responses[2].GetResponseRange(), &size)
	if err != nil {
		return empty, err
	}
	var enrollment *domain.NodeEnrollment
	if dynamicNode {
		rows, readErr := transactionReads(reply.Responses[len(reply.Responses)-1:], 1)
		if readErr != nil {
			return empty, readErr
		}
		if rows[0] != nil {
			record, err := decodeNodeEnrollment(rows[0], q.TenantID, enrollmentID)
			if err != nil {
				return empty, err
			}
			enrollment = &record
		}
	}
	switch q.Kind {
	case domain.InventoryCatalogInterfaces, domain.InventoryCatalogClients:
		view.Observations, err = s.catalogObservations(q, prefix, indexed, enrollment)
		if err != nil {
			return empty, err
		}
		view.Complete = len(view.Observations) != 0
		if q.Kind == domain.InventoryCatalogInterfaces && q.NamespaceID != "" {
			scope := domain.NodeRecoveryScope{TenantID: q.TenantID, NodeID: q.NodeID, NamespaceID: q.NamespaceID}
			if signer, found := s.writer.head.routedSigner(scope); found {
				view.ObservationSigner = &signer
			} else if enrollment != nil && enrollment.Scope == scope && enrollment.Authority == s.IdentityAuthority() &&
				enrollment.State(time.Now()) == "connected" {
				signer := enrollment.ReceiptSigner()
				view.ObservationSigner = &signer
			}
		}
		if q.Kind == domain.InventoryCatalogClients {
			roleRows, err := catalogRangeRows(reply.Responses[3].GetResponseRange(), &size)
			if err != nil {
				return empty, err
			}
			registered, err := catalogRangeRows(reply.Responses[4].GetResponseRange(), &size)
			if err != nil {
				return empty, err
			}
			aliases, err := catalogRangeRows(reply.Responses[5].GetResponseRange(), &size)
			if err != nil {
				return empty, err
			}
			view.Subjects, err = catalogSubjects(q, subjectPrefix, aliasPrefix, roleRows, aliases)
			if err != nil {
				return empty, err
			}
			if err := checkCatalogClientLinks(view.Subjects, subjectPrefix, clientPrefix, roleRows, registered); err != nil {
				return empty, err
			}
			applyCatalogObservedClients(view.Subjects, view.Observations)
			projected, err := catalogRangeRows(reply.Responses[6].GetResponseRange(), &size)
			if err != nil {
				return empty, err
			}
			identities, err := catalogRangeRows(reply.Responses[7].GetResponseRange(), &size)
			if err != nil {
				return empty, err
			}
			peers, err := s.wireGuardCensus(q.TenantID, projected, identities)
			if err != nil {
				return empty, err
			}
			view.Complete = false
			view.TransitClients = make(map[string]bool)
			for _, o := range view.Observations {
				if o.LastObservation != nil && o.LastObservation.Observation.Snapshot.Clients != nil {
					view.Complete = true
					obs := o.LastObservation.Observation
					for _, candidate := range obs.Snapshot.Clients.Clients {
						if peers.isTransit(obs, candidate) {
							view.TransitClients[candidate.CandidateID] = true
						}
					}
				}
			}
		}
		if err == nil && q.Kind == domain.InventoryCatalogInterfaces {
			view.InterfaceIdentities, err = s.catalogInterfaceIdentities(q, prefix, indexed, view.Observations)
		}
	case domain.InventoryCatalogSubjects:
		aliases, err := catalogRangeRows(reply.Responses[3].GetResponseRange(), &size)
		if err != nil {
			return empty, err
		}
		view.Subjects, err = catalogSubjects(q, prefix, aliasPrefix, indexed, aliases)
		if err != nil {
			return empty, err
		}
		for _, subject := range view.Subjects {
			if subject.Discovery != nil {
				observations, err := catalogRangeRows(reply.Responses[4].GetResponseRange(), &size)
				if err != nil {
					return empty, err
				}
				registered, err := catalogRangeRows(reply.Responses[5].GetResponseRange(), &size)
				if err != nil {
					return empty, err
				}
				if err := checkCatalogClientLinks(view.Subjects, subjectPrefix, clientPrefix, indexed, registered); err != nil {
					return empty, err
				}
				views, err := s.catalogObservations(q, nodePrefix, observations, enrollment)
				if err != nil {
					return empty, err
				}
				applyCatalogObservedClients(view.Subjects, views)
				break
			}
		}
		view.Complete = true
	}
	if err != nil {
		return empty, err
	}
	return view, nil
}

func checkCatalogClientLinks(subjects []domain.InventoryCatalogSubject, subjectPrefix, clientPrefix string, subjectsByKey, links map[string]*mvccpb.KeyValue) error {
	for _, subject := range subjects {
		if subject.Discovery == nil {
			continue
		}
		link := links[clientPrefix+subject.Discovery.CandidateID]
		record := subjectsByKey[subjectPrefix+component(subject.SubjectID)+"/registration"]
		if !immutableKV(link) || link.Lease != 0 || string(link.Value) != subject.SubjectID || link.ModRevision != record.ModRevision {
			return controller.ErrOutcomeUnknown
		}
	}
	return nil
}

func catalogRangeRead(prefix string) clientv3.Op {
	return clientv3.OpGet(prefix, clientv3.WithPrefix(), clientv3.WithLimit(maxInventoryCatalogRecords+1))
}

func catalogRangeRows(response *etcdserverpb.RangeResponse, totalBytes *int) (map[string]*mvccpb.KeyValue, error) {
	if response == nil || response.More || len(response.Kvs) > maxInventoryCatalogRecords {
		return nil, controller.ErrOutcomeUnknown
	}
	rows := make(map[string]*mvccpb.KeyValue, len(response.Kvs))
	for _, row := range response.Kvs {
		*totalBytes += len(row.Key) + len(row.Value)
		if *totalBytes > maxInventoryCatalogBytes || row.Lease != 0 {
			return nil, controller.ErrOutcomeUnknown
		}
		rows[string(row.Key)] = row
	}
	return rows, nil
}

func canonicalCatalogComponent(raw string) (string, bool) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return string(decoded), err == nil && base64.RawURLEncoding.EncodeToString(decoded) == raw
}

func (s *Store) catalogObservations(q domain.InventoryCatalogQuery, prefix string, rows map[string]*mvccpb.KeyValue, enrollment *domain.NodeEnrollment) ([]domain.InventoryObservationView, error) {
	type stream struct {
		scope  domain.InventoryObservationScope
		source domain.InventorySource
	}
	streams := map[string]stream{}
	for key := range rows {
		parts := strings.Split(strings.TrimPrefix(key, prefix), "/")
		if len(parts) < 2 || parts[1] != "inventory" {
			continue
		}
		if len(parts) < 7 || parts[3] != "sources" {
			return nil, ErrInventoryState
		}
		namespace, nsOK := canonicalCatalogComponent(parts[0])
		point, pOK := canonicalCatalogComponent(parts[2])
		kind, kOK := canonicalCatalogComponent(parts[4])
		sourceKey, sOK := canonicalCatalogComponent(parts[5])
		if !nsOK || !pOK || !kOK || !sOK {
			return nil, ErrInventoryState
		}
		if q.NamespaceID != "" && q.NamespaceID != namespace {
			continue
		}
		if q.IngressPointID != "" && q.IngressPointID != point {
			continue
		}
		scope := domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: q.TenantID, NodeID: q.NodeID, NamespaceID: namespace}, IngressPointID: point}
		source := domain.InventorySource{Kind: domain.InventorySourceKind(kind), NativeKey: sourceKey}
		if !scope.Valid() || !source.Valid() {
			return nil, ErrInventoryState
		}
		if (parts[6] == "current" || parts[6] == "watermark") && len(parts) != 7 || parts[6] == "boots" && len(parts) != 8 ||
			parts[6] != "current" && parts[6] != "watermark" && parts[6] != "boots" {
			return nil, ErrInventoryState
		}
		keys := inventoryKeys(s.root, scope, source)
		streams[keys.current] = stream{scope, source}
	}
	ordered := make([]string, 0, len(streams))
	for key := range streams {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)
	result := make([]domain.InventoryObservationView, 0, len(ordered))
	for _, key := range ordered {
		stream := streams[key]
		keys := inventoryKeys(s.root, stream.scope, stream.source)
		signer, found := s.writer.head.routedSigner(stream.scope.NodeRecoveryScope)
		active := true
		if !found {
			if enrollment == nil || enrollment.CurrentCertificate == nil || enrollment.Scope != stream.scope.NodeRecoveryScope ||
				!enrollment.Spec.Platform.AcceptsSource(stream.source.Kind) {
				return nil, ErrInventoryState
			}
			active = enrollment.Authority == s.IdentityAuthority() && enrollment.State(time.Now()) == "connected"
			signer = enrollment.ReceiptSigner()
		}
		proof, valid := decodeInventoryCurrent(rows[keys.current], rows[keys.watermark], s.writer.head, stream.scope, stream.source, signer)
		if !valid {
			return nil, ErrInventoryState
		}
		boot, valid := decodeInventoryNodeBoot(rows[keys.nodeBoot])
		if !valid || !validInventoryNodeBootHistory(rows[keys.nodeBootHistory(boot.BootID)], rows[keys.nodeBoot]) ||
			!validInventoryBoot(rows[keys.boot(proof.Observation.BootID)], rows[keys.current], proof.Observation) {
			return nil, ErrInventoryState
		}
		freshness := domain.InventoryStale
		if active && boot.BootID == proof.Observation.BootID && inventoryActiveEpoch(proof.Observation, s.writer.head) && proof.Observation.FreshAt(time.Now()) {
			freshness = domain.InventoryFresh
		}
		result = append(result, domain.InventoryObservationView{Freshness: freshness, LastObservation: &proof})
	}
	return result, nil
}

func catalogSubjects(q domain.InventoryCatalogQuery, prefix, aliasPrefix string, rows, aliases map[string]*mvccpb.KeyValue) ([]domain.InventoryCatalogSubject, error) {
	ids := map[string]bool{}
	for key := range rows {
		parts := strings.Split(strings.TrimPrefix(key, prefix), "/")
		if len(parts) != 2 || parts[1] != "registration" && parts[1] != "reservation" {
			return nil, controller.ErrOutcomeUnknown
		}
		id, valid := canonicalCatalogComponent(parts[0])
		if !valid || !sandboxNodeID(id) {
			return nil, controller.ErrOutcomeUnknown
		}
		ids[id] = true
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	result := []domain.InventoryCatalogSubject{}
	for _, id := range ordered {
		key := prefix + component(id)
		subject, err := decodeCurrentIngressSubject(rows[key+"/registration"], rows[key+"/reservation"], aliases[aliasPrefix+component(id)], q.TenantID, id)
		if err != nil {
			return nil, err
		}
		if subject.NodeID != q.NodeID || q.IngressPointID != "" && subject.IngressPointID != q.IngressPointID {
			continue
		}
		result = append(result, domain.InventoryCatalogSubject{TenantID: subject.TenantID, NodeID: subject.NodeID, IngressPointID: subject.IngressPointID,
			SubjectID: subject.SubjectID, Alias: subject.Alias, AliasRevision: subject.AliasRevision, Discovery: subject.Discovery})
	}
	return result, nil
}

// Associate only the fresh, individually attributed client in the original
// registration's node, namespace, ingress and source. A node-wide catalogue
// can never substitute a similarly named device or another connection.
func applyCatalogObservedClients(subjects []domain.InventoryCatalogSubject, observations []domain.InventoryObservationView) {
	registered := make(map[string]*domain.InventoryCatalogSubject, len(subjects))
	for i := range subjects {
		if subjects[i].Discovery != nil {
			registered[subjects[i].Discovery.CandidateID] = &subjects[i]
		}
	}
	for _, view := range observations {
		if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
			continue
		}
		o := view.LastObservation.Observation
		if o.Snapshot.Clients == nil {
			continue
		}
		for _, client := range o.Snapshot.Clients.Clients {
			subject := registered[client.CandidateID]
			if subject != nil && subject.TenantID == o.Scope.TenantID && subject.NodeID == o.Scope.NodeID && subject.IngressPointID == o.Scope.IngressPointID &&
				subject.Discovery.NamespaceID == o.Scope.NamespaceID && subject.Discovery.Source == o.Source && client.Visibility == domain.SubjectIndividual &&
				client.State != "conflict" && client.CandidateID == domain.InventoryClientFingerprint(o.Scope, o.Source, client) {
				subject.ObservedName = client.NativeName
				subject.ObservedAddresses = client.Addresses
			}
		}
	}
}

func (s *Store) listInventoryEgresses(ctx context.Context, q domain.InventoryCatalogQuery, request controller.AtomicCommit, keys commitKeys, access *domain.ConsoleAccess) (domain.InventoryCatalogView, error) {
	var empty domain.InventoryCatalogView
	key := inputsKey(keys)
	fenceKey := inputFenceKey(key)
	reply, err := s.txn(ctx).If(s.authConditions(keys, request.AuthorizationFence)...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(key), clientv3.OpGet(fenceKey)).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(reply.Responses, 4)
	if err != nil || !validFence(rows[0], rows[1], request) {
		return empty, controller.ErrAuthorizationUnknown
	}
	inputs, err := decodeCompilationInputs(rows[2], q.TenantID, q.ResourceID)
	if err != nil {
		return empty, err
	}
	conditions, err := s.pinCompilationInputs(ctx, key, rows[2], inputs.Generation, s.authConditions(keys, request.AuthorizationFence))
	if err != nil {
		return empty, err
	}
	if rows[2] == nil && rows[3] != nil || rows[2] != nil && (!durableAuthRecord(rows[3], 128) || string(rows[3].Value) != inputFenceValue(inputs.Generation, rows[2].Value)) {
		return empty, controller.ErrOutcomeUnknown
	}
	conditions = append(conditions, recordCondition(fenceKey, rows[3]))
	conditions = append(conditions, s.authConditions(keys, request.AuthorizationFence)...)
	view := domain.InventoryCatalogView{AuthorityEpoch: s.writer.head.Epoch, AuthorityGeneration: s.writer.head.Generation}
	if rows[2] != nil {
		inputDigest := digestBytes(rows[2].Value)
		if q.EgressTemplate {
			var templatePins []clientv3.Cmp
			inputs, inputDigest, templatePins, err = s.readDeviceEgressCatalogTemplate(ctx, request, keys, inputs, inputDigest, conditions)
			if err != nil {
				return empty, err
			}
			conditions = append(conditions, templatePins...)
		}
		seed, err := json.Marshal(map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": q.TenantID, "defaultAction": map[string]string{"kind": "block"}, "rules": []string{}, "addressGroups": []string{}})
		if err != nil {
			return empty, err
		}
		version, snapshots, err := releaseSnapshots(inputs, 1, seed)
		if err != nil {
			return empty, err
		}
		view.Egresses, err = compiler.InventoryEgressCatalog(q.TenantID, version, snapshots)
		if err != nil {
			return empty, err
		}
		view.Complete = true
		view.InputGeneration = inputs.Generation
		view.InputDigest = inputDigest
		if access != nil && len(view.Egresses) != 0 {
			var current domain.AuthFence
			if decode(rows[0].Value, &current) != nil || current.Snapshot.PGRevision != access.AuthorizationRevision {
				return empty, controller.ErrAuthorizationChanged
			}
			if err := s.attachRegisteredEgressAliases(ctx, request, conditions, view.Egresses, access.Resources, q.EgressTemplate); err != nil {
				return empty, err
			}
		}
	}
	checked, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !checked.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	rows, err = transactionReads(checked.Responses, 2)
	if err != nil || !validFence(rows[0], rows[1], request) {
		return empty, controller.ErrAuthorizationUnknown
	}
	return view, nil
}
