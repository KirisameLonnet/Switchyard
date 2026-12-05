package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) meshPublicationGuards(ctx context.Context, inputs domain.CompilationInputs, expected *uint64) ([]clientv3.Cmp, error) {
	if revision := compiler.MixedMeshRetirementRevision(inputs.Capabilities); revision != 0 && (expected == nil || revision != *expected) {
		return nil, meshEvidenceChanged()
	}
	mesh, err := compiler.MixedMeshPublicationInputs(inputs.TenantID, inputs.Capabilities, time.Now())
	if err != nil {
		return nil, controller.RejectCompilation(err)
	}
	var checks []clientv3.Cmp
	for _, supplied := range compiler.MixedMeshPFRetirementSuccessors(inputs.Capabilities) {
		peer := supplied.Peer
		if peer.Activation == nil || peer.Scope.TenantID != inputs.TenantID || peer.Activation.Receipt.Permit.Assignment.Release.ResourceID != inputs.ResourceID ||
			(expected != nil && peer.Activation.Receipt.Permit.Assignment.Release.Revision != *expected) {
			return nil, meshEvidenceChanged()
		}
		pinned, pins, err := s.pinPFScopeRetirementSuccessor(ctx, peer.Scope, *peer.Activation)
		if err != nil || pinned == nil || !reflect.DeepEqual(supplied, *pinned) {
			return nil, meshEvidenceChanged()
		}
		checks = append(checks, pins...)
	}
	authority := s.IdentityAuthority()
	streams := make(map[inventoryStreamKeys]inventoryStream)
	for _, path := range mesh {
		if path.AuthorityID != authority.ID {
			return nil, meshEvidenceChanged()
		}
		if expected != nil && path.BaseRevision != *expected {
			return nil, meshEvidenceChanged()
		}
		roles, err := s.meshRoleGuards(ctx, path)
		if err != nil {
			return nil, err
		}
		checks = append(checks, roles...)
		egress, err := s.meshNamedEgressGuards(ctx, path)
		if err != nil {
			return nil, err
		}
		checks = append(checks, egress...)
		latest := make([]compiler.MeshNativeReports, 0, len(path.Reports))
		changed := false
		for _, report := range path.Reports {
			if report.AuthorityEpoch != authority.Epoch || report.AuthorityGeneration != authority.Generation {
				return nil, meshEvidenceChanged()
			}
			active, pins, err := s.activeInventorySigner(ctx, report.Signer.Scope)
			if err != nil || active != report.Signer {
				return nil, meshEvidenceChanged()
			}
			checks = append(checks, pins...)
			current, updated, pins, err := s.meshObservationGuards(ctx, report, streams)
			if err != nil {
				return nil, err
			}
			latest = append(latest, current)
			changed = changed || updated
			checks = append(checks, pins...)
		}
		if changed && !compiler.SameMeshPathOnCurrentReports(path, latest, time.Now().UTC()) {
			return nil, meshEvidenceChanged()
		}
	}
	// The transaction compares the complete deduplicated read set. Its
	// storage limit applies to the whole transaction, not an individual input.
	return uniqueDevicePolicyGuards(checks), nil
}

func (s *Store) meshNamedEgressGuards(ctx context.Context, path compiler.MeshRouteInput) ([]clientv3.Cmp, error) {
	if path.EgressRevision == 0 && !domain.IsRegisteredEgressID(path.EgressID) {
		return nil, nil // A pre-existing operator compiler candidate.
	}
	tenant := path.Request.TenantID
	resource := domain.EgressTargetResourceID(tenant, path.EgressID)
	key := egressRegistrationMetadata(keysFor(s.root, controller.AtomicCommit{TenantID: tenant, ResourceID: resource}, 0, ""))
	archive := key + "-archived"
	result, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(archive)).Commit()
	if err != nil {
		return nil, publicationStorageFailure("read publication egress registration", err)
	}
	rows, err := transactionReads(result.Responses, 2)
	if err != nil || rows[0] == nil || rows[1] != nil {
		return nil, meshEvidenceChanged()
	}
	stored, valid := decodeEgressRegistration(rows[0], controller.AtomicIntentRead{TenantID: tenant, ResourceID: resource})
	ref := stored.Record.Evidence.Selection.Interface
	if !valid || stored.Record.Archived || stored.Record.Revision != path.EgressRevision ||
		ref.Scope.NodeRecoveryScope != path.Request.Exit.Scope || ref.InterfaceID != path.Request.Exit.InterfaceID ||
		(ref.Source.Kind != domain.InventoryLinuxNetlink && ref.Source.Kind != domain.InventoryOpenWrtNetifd) ||
		!slices.ContainsFunc(path.Reports, func(report compiler.MeshNativeReports) bool {
			return report.Signer.Scope == ref.Scope.NodeRecoveryScope && slices.ContainsFunc(report.Observations, func(view domain.InventoryObservationView) bool {
				return view.LastObservation != nil && view.LastObservation.Observation.Source == ref.Source
			})
		}) {
		return nil, meshEvidenceChanged()
	}
	return []clientv3.Cmp{recordCondition(key, rows[0]), recordCondition(archive, nil)}, nil
}

// PrepareMeshCompilationInputs creates or refreshes an authorized input generation. It
// does not write an intent, Work or native installation state.
func (s *Store) PrepareMeshCompilationInputs(ctx context.Context, req controller.AtomicCommit, paths ...compiler.MeshRouteInput) (uint64, error) {
	if s == nil || s.writer == nil || req.ExpectedRevision == math.MaxUint64 || len(paths) == 0 || len(paths) > 16 ||
		!sandboxNodeID(req.ResourceID) || domain.IsRoleBindingResourceID(req.ResourceID) || domain.IsObjectLibraryResourceID(req.ResourceID) || domain.IsEgressTargetResourceID(req.ResourceID) {
		return 0, controller.ErrInvalidRequest
	}
	for _, path := range paths {
		if path.BaseRevision != req.ExpectedRevision || path.Request.TenantID != req.TenantID ||
			path.EgressRevision == 0 || !domain.IsRegisteredEgressID(path.EgressID) {
			return 0, controller.ErrInvalidRequest
		}
	}
	keys := keysFor(s.root, req, 0, "")
	current, conditions, err := s.readCompilationScope(ctx, req, keys, req.ExpectedRevision)
	if err != nil {
		return 0, err
	}
	if current.Generation == math.MaxUint64 {
		return 0, meshPreparationUnavailable()
	}
	conditions = append(conditions, s.authConditions(keys, req.AuthorizationFence)...)
	rebindPins, err := s.meshRebindGuards(ctx, req, paths, false)
	if err != nil {
		return 0, err
	}
	conditions = append(conditions, rebindPins...)
	if current.Generation == 0 {
		if req.ExpectedRevision != 0 || !domain.IsManagedPolicyPackageID(req.ResourceID) {
			return 0, meshPreparationUnavailable()
		}
		scope := controller.AtomicIntentRead{TenantID: req.TenantID, ResourceID: req.ResourceID, AuthorizationFence: req.AuthorizationFence}
		policy, err := s.readPolicyPackage(ctx, scope)
		if err != nil {
			return 0, err
		}
		if policy.snapshot == nil || policy.Record.Archived || policy.Record.PublishedRevision != 0 {
			return 0, meshPreparationUnavailable()
		}
		conditions = append(conditions, recordCondition(policy.metadataKey, policy.snapshot), recordCondition(policy.archiveKey, nil))
	}
	prepared := current
	now := time.Now()
	for _, path := range paths {
		path, pins, err := s.loadMeshPathPreparation(ctx, req, path)
		if err != nil {
			return 0, err
		}
		conditions = append(conditions, pins...)
		if prepared.Generation == 0 {
			prepared, err = compiler.PrepareInitialMixedMeshInputs(req.TenantID, req.ResourceID, path, now)
		} else {
			if current.Generation != 0 {
				prepared.Generation = current.Generation
			}
			prepared, err = compiler.PrepareMixedMeshInputs(prepared, path, now)
		}
		if err != nil {
			return 0, controller.RejectCompilation(err)
		}
	}
	if current.Generation != 0 && prepared.Capabilities.Digest != current.Capabilities.Digest {
		prepared.Generation = current.Generation + 1
	}
	if err := compiler.ValidateMixedMeshPreparation(prepared); err != nil {
		return 0, controller.RejectCompilation(err)
	}
	guards, err := s.meshPublicationGuards(ctx, prepared, &req.ExpectedRevision)
	if err != nil {
		return 0, err
	}
	conditions = append(conditions, guards...)
	return s.storePreparedMeshInputs(ctx, keys, req, current, prepared, uniqueDevicePolicyGuards(conditions))
}

type MeshPathPreparationNeeded struct {
	Path  compiler.MeshRouteInput
	Cause error
}

func (e *MeshPathPreparationNeeded) Error() string { return e.Cause.Error() }
func (e *MeshPathPreparationNeeded) Unwrap() error { return e.Cause }

func (s *Store) loadMeshPathPreparation(ctx context.Context, req controller.AtomicCommit, path compiler.MeshRouteInput) (compiler.MeshRouteInput, []clientv3.Cmp, error) {
	var conditions []clientv3.Cmp
	if len(path.WithdrawOpenWrt) != 0 && !hasOpenWrtTerminal(path) {
		return path, nil, &MeshPathPreparationNeeded{Path: path, Cause: ErrMeshOpenWrtPreparationRequired}
	}
	if hasOpenWrtTerminal(path) {
		terminal, pins, err := s.loadMeshOpenWrtPreparation(ctx, req, path.Request.Exit.Scope, path.WithdrawOpenWrt)
		if err != nil {
			if errors.Is(err, controller.ErrPlanRejected) {
				err = &MeshPathPreparationNeeded{Path: path, Cause: ErrMeshOpenWrtPreparationRequired}
			}
			return path, nil, err
		}
		if !observedOpenWrtTerminalDigest(path, terminal.Preparation.RoutingDigest) {
			return path, nil, &MeshPathPreparationNeeded{Path: path, Cause: ErrMeshOpenWrtPreparationRequired}
		}
		path.OpenWrt = &terminal
		conditions = append(conditions, pins...)
	}
	if len(path.WithdrawPF) != 0 && !path.ProposedPFOrigin {
		return path, nil, &MeshPathPreparationNeeded{Path: path, Cause: ErrMeshPFPreparationRequired}
	}
	if path.ProposedPFOrigin {
		scope := path.Request.Origin.Scope
		raw, pins, err := s.loadMeshNativePreparation(ctx, req, scope, domain.NodeEnrollmentOPNsense, path.WithdrawPF)
		if err != nil {
			if errors.Is(err, controller.ErrPlanRejected) {
				err = &MeshPathPreparationNeeded{Path: path, Cause: ErrMeshPFPreparationRequired}
			}
			return path, nil, err
		}
		var preparation compiler.OPNsensePolicyCapabilities
		if json.Unmarshal(raw, &preparation) != nil {
			return path, nil, preparationRequired()
		}
		if preparation.Preparation.Digest() != path.PreparedPFPathDigest {
			return path, nil, &MeshPathPreparationNeeded{Path: path, Cause: ErrMeshPFPreparationRequired}
		}
		path.PreparedPF = &preparation
		conditions = append(conditions, pins...)
	}
	return path, conditions, nil
}

func (s *Store) storePreparedMeshInputs(ctx context.Context, keys commitKeys, req controller.AtomicCommit,
	current, prepared domain.CompilationInputs, conditions []clientv3.Cmp,
) (uint64, error) {
	inputKey := inputsKey(keys)
	fenceKey := inputFenceKey(inputKey)
	proof, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.current), clientv3.OpGet(fenceKey), clientv3.OpGet(inputKey)).Commit()
	if err != nil {
		return 0, controller.ErrOutcomeUnknown
	}
	if !proof.Succeeded {
		return 0, controller.ErrRevisionConflict
	}
	rows, err := transactionReads(proof.Responses, 3)
	if err != nil {
		return 0, controller.ErrOutcomeUnknown
	}
	if current.Generation == 0 {
		if rows[1] != nil || rows[2] != nil {
			return 0, controller.ErrOutcomeUnknown
		}
	} else if rows[2] == nil || !durableAuthRecord(rows[1], 128) || string(rows[1].Value) != inputFenceValue(current.Generation, rows[2].Value) {
		return 0, controller.ErrOutcomeUnknown
	}
	version, err := readCurrent(rows[0])
	if err != nil || version.Revision != req.ExpectedRevision {
		return 0, controller.ErrRevisionConflict
	}
	if prepared.Generation == current.Generation {
		return prepared.Generation, nil
	}
	value, err := json.Marshal(prepared)
	if err != nil || len(value) > maxCompilationInputs {
		return 0, meshPreparationUnavailable()
	}
	past := inputGenerationKey(inputKey, prepared.Generation)
	conditions = append(conditions, recordCondition(keys.current, rows[0]), recordCondition(fenceKey, rows[1]),
		recordCondition(devicePolicyTargetSealKey(keys), nil), recordCondition(past, nil))
	reply, err := s.txn(ctx).If(uniqueDevicePolicyGuards(conditions)...).Then(
		clientv3.OpPut(inputKey, string(value)), clientv3.OpPut(past, string(value)),
		clientv3.OpPut(fenceKey, inputFenceValue(prepared.Generation, value)),
	).Commit()
	if err != nil {
		return 0, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return 0, controller.ErrRevisionConflict
	}
	return prepared.Generation, nil
}

// PublishedMeshPaths reads the release's immutable compilation inputs.
// A different browser's prepared drafts cannot replace this baseline.
func (s *Store) PublishedMeshPaths(ctx context.Context, req controller.AtomicCommit) ([]compiler.MeshRouteInput, error) {
	if req.ExpectedRevision == 0 {
		return nil, nil
	}
	keys := keysFor(s.root, req, 0, "")
	head, err := s.readAuthorizedWorkRanges(ctx, req, keys, nil, []clientv3.Op{clientv3.OpGet(keys.current)})
	if err != nil {
		return nil, err
	}
	current := oneWorkListRow(head[0])
	v, err := readCurrent(current)
	if err != nil || v.Revision != req.ExpectedRevision {
		return nil, controller.ErrRevisionConflict
	}
	inputs, err := s.publishedMeshInputs(ctx, req, v, []clientv3.Cmp{recordCondition(keys.current, current)})
	if err != nil || inputs.Generation == 0 {
		return nil, err
	}
	return compiler.PublishedMeshRequests(inputs)
}

func (s *Store) publishedMeshInputs(ctx context.Context, req controller.AtomicCommit, v currentRecord,
	pins []clientv3.Cmp,
) (domain.CompilationInputs, error) {
	var empty domain.CompilationInputs
	keys := keysFor(s.root, req, v.Revision, v.WorkID)
	rows, err := s.readAuthorizedWorkRanges(ctx, req, keys, pins, []clientv3.Op{
		clientv3.OpGet(keys.version), clientv3.OpGet(keys.work), clientv3.OpGet(keys.audit), clientv3.OpGet(releaseKey(keys)),
	})
	if err != nil {
		return empty, err
	}
	history := make([]*mvccpb.KeyValue, len(rows))
	for i := range rows {
		history[i] = oneWorkListRow(rows[i])
	}
	if verifyHistory(history, req.TenantID, req.ResourceID, v.Revision, v.WorkID, v.Digest, "") != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if history[3] == nil {
		return empty, nil
	}
	var release releaseRecord
	if decode(history[3].Value, &release) != nil || release.InputGeneration == 0 {
		return empty, controller.ErrOutcomeUnknown
	}
	rows, err = s.readAuthorizedWorkRanges(ctx, req, keys, append(pins, recordCondition(releaseKey(keys), history[3])),
		[]clientv3.Op{clientv3.OpGet(inputGenerationKey(inputsKey(keys), release.InputGeneration))})
	if err != nil {
		return empty, err
	}
	row := oneWorkListRow(rows[0])
	inputs, err := decodeCompilationInputs(row, req.TenantID, req.ResourceID)
	if err != nil || !immutableKV(row) || inputs.Generation != release.InputGeneration {
		return empty, controller.ErrOutcomeUnknown
	}
	return inputs, nil
}

func (s *Store) PreviousMeshChoice(ctx context.Context, req controller.AtomicCommit, subject, egress string, packets compiler.PacketClass) (*compiler.TopologyPathChoice, error) {
	keys := keysFor(s.root, req, 0, "")
	current, pins, err := s.readCompilationScope(ctx, req, keys, req.ExpectedRevision)
	if err != nil {
		return nil, err
	}
	if retired := compiler.MixedMeshRetirementRevision(current.Capabilities); retired != 0 && retired+1 == req.ExpectedRevision {
		index := keysFor(s.root, req, retired, "").workIndex
		rows, err := s.readAuthorizedWorkRanges(ctx, req, keys, pins, []clientv3.Op{clientv3.OpGet(index)})
		if err != nil {
			return nil, err
		}
		row := oneWorkListRow(rows[0])
		if !immutableKV(row) || !durableAuthRecord(row, 128) {
			return nil, controller.ErrOutcomeUnknown
		}
		// A historical route is a preference only. Every selected edge
		// still needs current signed forwarding and return observations.
		current, err = s.publishedMeshInputs(ctx, req, currentRecord{Revision: retired, WorkID: string(row.Value)},
			append(pins, recordCondition(index, row)))
		if err != nil {
			return nil, err
		}
	}
	return compiler.PreviousMixedMeshChoice(current, subject, egress, packets), nil
}

func meshPreparationUnavailable() error {
	return controller.RejectCompilation(compiler.CompileDiagnostic{
		Code: "unsupported-capability", Field: "capabilities.mesh", Details: "the policy has no matching staged native preparation",
	})
}

func meshRoutingOwnerKey(root, node, namespace string) string {
	return root + "/mesh-routing-owner/" + component(node) + "/" + component(namespace)
}

func meshRoutingOwnerValue(request controller.AtomicCommit) string {
	return component(request.TenantID) + "." + component(request.ResourceID)
}

func matchesMeshRoutingOwner(row *mvccpb.KeyValue, request controller.AtomicCommit) bool {
	return row == nil || immutableKV(row) && durableAuthRecord(row, 1024) && string(row.Value) == meshRoutingOwnerValue(request)
}

// releaseTargetReservations prepares all native ownership checks and writes
// for the staged Work. Preview uses the checks without the writes.
func (s *Store) releaseTargetReservations(ctx context.Context, request controller.AtomicCommit, inputs domain.CompilationInputs, artifact []byte, hash string) ([]clientv3.Cmp, []clientv3.Op, error) {
	pools, reservations, err := compiler.MeshReservationScopes(artifact, request.TenantID, hash)
	if err != nil {
		return nil, nil, controller.ErrPlanConflict
	}
	native := make([]domain.NodeRecoveryScope, 0, len(reservations))
	for _, reservation := range reservations {
		native = append(native, reservation.Scope)
	}
	checks, err := s.guardDevicePolicyTargetsInRelease(ctx, request, inputs, artifact, native)
	if err != nil {
		return nil, nil, err
	}
	scopes := slices.Clone(native)
	for _, pool := range pools {
		scope := domain.NodeRecoveryScope{TenantID: request.TenantID, NodeID: pool.Scope.NodeID, NamespaceID: pool.Scope.NamespaceID}
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	if len(scopes) == 0 {
		return checks, nil, nil
	}
	owner := meshRoutingOwnerValue(request)
	keys := make([]string, 0, len(scopes))
	reads := make([]clientv3.Op, 0, len(scopes))
	for _, scope := range scopes {
		key := meshRoutingOwnerKey(s.root, scope.NodeID, scope.NamespaceID)
		keys = append(keys, key)
		reads = append(reads, clientv3.OpGet(key))
	}
	response, err := s.txn(ctx).Then(reads...).Commit()
	if err != nil {
		return nil, nil, publicationStorageFailure("read publication routing ownership", err)
	}
	rows, err := transactionReads(response.Responses, len(keys))
	if err != nil {
		return nil, nil, err
	}
	var writes []clientv3.Op
	for i, key := range keys {
		scope := scopes[i]
		row := rows[i]
		if !matchesMeshRoutingOwner(row, request) {
			return nil, nil, controller.RejectCompilation(compiler.CompileDiagnostic{
				Code: "ownership-conflict", Field: "capabilities.mesh", NodeID: scope.NodeID,
				Details: "the native routing scope belongs to a different staged policy",
			})
		}
		if i := slices.Index(native, scope); i >= 0 {
			reservation := reservations[i]
			var pins []clientv3.Cmp
			var err error
			if reservation.Platform == compiler.RoutePlatformOpenWrt && reservation.OpenWrtLocal != nil {
				var local openWrtLocalCheckpoint
				pins, local, err = s.pinOpenWrtLocalCheckpoint(ctx, request, scope)
				if err == nil && (!reflect.DeepEqual(local.proof, reservation.OpenWrtLocal) ||
					!reflect.DeepEqual(local.active, reservation.OpenWrtLocalActive)) {
					err = controller.ErrPlanConflict
				}
			} else if reservation.PFStagedLocal != nil {
				pins, err = s.pinMeshStagedLocal(ctx, request, scope, reservation.PFStagedLocal, nil)
			} else {
				pins, _, err = s.pinMeshNativeTargetBasis(ctx, request, scope, nil, reservation.PFLocal)
			}
			if err != nil {
				return nil, nil, err
			}
			checks = append(checks, pins...)
		}
		checks = append(checks, recordCondition(key, row))
		if row == nil {
			writes = append(writes, clientv3.OpPut(key, owner))
		}
	}
	return checks, writes, nil
}

func (s *Store) meshRoleGuards(ctx context.Context, path compiler.MeshRouteInput) ([]clientv3.Cmp, error) {
	request := path.Request
	key, reservation := ingressSubjectKeys(s.root, request.TenantID, request.SubjectID)
	result, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(reservation)).Commit()
	if err != nil {
		return nil, publicationStorageFailure("read publication ingress registration", err)
	}
	rows, err := transactionReads(result.Responses, 2)
	if err != nil {
		return nil, err
	}
	role, err := decodeIngressSubject(rows[0], rows[1], request.TenantID, request.SubjectID)
	if err != nil || role == nil || role.Discovery == nil || role.NodeID != request.Origin.Scope.NodeID ||
		role.Discovery.NamespaceID != request.Origin.Scope.NamespaceID || role.Discovery.CandidateID != request.SourceCandidateID ||
		path.OriginIngressPointID != "" && role.IngressPointID != path.OriginIngressPointID {
		return nil, meshEvidenceChanged()
	}
	scope := domain.InventoryObservationScope{NodeRecoveryScope: request.Origin.Scope, IngressPointID: role.IngressPointID}
	for _, report := range path.Reports {
		if report.Signer.Scope != request.Origin.Scope {
			continue
		}
		for _, row := range report.Observations {
			if row.Freshness != domain.InventoryFresh || row.LastObservation == nil {
				continue
			}
			observed := row.LastObservation.Observation
			if observed.Scope == scope && observed.Source == role.Discovery.Source && observed.Snapshot.Clients != nil &&
				slices.ContainsFunc(observed.Snapshot.Clients.Clients, func(client domain.InventoryClient) bool {
					return client.CandidateID == request.SourceCandidateID && client.InterfaceID == request.Origin.InterfaceID
				}) {
				return []clientv3.Cmp{recordCondition(key, rows[0]), recordCondition(reservation, rows[1])}, nil
			}
		}
	}
	return nil, meshEvidenceChanged()
}

func (s *Store) meshObservationGuards(ctx context.Context, report compiler.MeshNativeReports,
	streams map[inventoryStreamKeys]inventoryStream,
) (compiler.MeshNativeReports, bool, []clientv3.Cmp, error) {
	currentReport := report
	currentReport.Observations = nil
	changed := false
	var checks []clientv3.Cmp
	for _, view := range report.Observations {
		if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
			continue
		}
		proof := view.LastObservation.Observation
		keys := inventoryKeys(s.root, proof.Scope, proof.Source)
		stream, found := streams[keys]
		if !found {
			var err error
			stream, err = s.readInventoryStream(ctx, keys, proof.Scope, proof.Source, report.Signer)
			if err != nil {
				return compiler.MeshNativeReports{}, false, nil, meshEvidenceChanged()
			}
			streams[keys] = stream
		}
		if stream.current == nil || stream.last.Observation.BootID != proof.BootID ||
			stream.last.Observation.Sequence < proof.Sequence ||
			stream.last.Observation.Sequence == proof.Sequence && stream.last.Observation.SnapshotHash != proof.SnapshotHash {
			return compiler.MeshNativeReports{}, false, nil, meshEvidenceChanged()
		}
		current := inventoryConfirmationObservation(stream, s.writer.head)
		if current.Freshness != domain.InventoryFresh {
			return compiler.MeshNativeReports{}, false, nil, meshEvidenceChanged()
		}
		changed = changed || stream.last.Observation.SnapshotHash != proof.SnapshotHash
		currentReport.Observations = append(currentReport.Observations, current)
		checks = append(checks, stream.conditions...)
		for _, iface := range proof.Snapshot.Interfaces {
			ref := domain.InventoryInterfaceReference{Scope: proof.Scope, Source: proof.Source, InterfaceID: iface.InterfaceID}
			confirmed := report.InterfaceIdentities[ref.Digest()].Confirmation
			if confirmed == nil {
				continue
			}
			registered, err := s.readInventoryInterfaceConfirmation(ctx, ref)
			if err != nil || !reflect.DeepEqual(registered.confirmation, confirmed) {
				return compiler.MeshNativeReports{}, false, nil, meshEvidenceChanged()
			}
			identity, err := domain.AssessInventoryInterfaceIdentity(ref, current, registered.confirmation, time.Now())
			if err != nil || identity.State != domain.InventoryIdentityConfirmed {
				return compiler.MeshNativeReports{}, false, nil, meshEvidenceChanged()
			}
			checks = append(checks, registered.conditions...)
		}
	}
	return currentReport, changed, checks, nil
}

func meshEvidenceChanged() error {
	return controller.RejectCompilation(compiler.CompileDiagnostic{
		Code: "stale-input", Field: "capabilities.mesh", Details: "the registered path reports or interface confirmations changed",
	})
}
