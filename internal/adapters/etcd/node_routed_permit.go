package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrRoutedPermit = errors.New("routed assignment is stale or not authorized for this node scope")

type RoutedAssignment struct {
	Permit   domain.RoutedPlanPermit        `json:"permit"`
	Artifact compiler.LinuxHostNodeArtifact `json:"artifact"`
}

type routedRecord struct {
	RoutedAssignment
	ReleaseRevision int64              `json:"releaseModRevision"`
	InputFence      string             `json:"inputFence"`
	Dependencies    []routedDependency `json:"dependencies,omitempty"`
}

func routedKeys(root, tenant, node, namespace, operation string) (string, string) {
	t := root + "/tenants/" + component(tenant)
	n := t + "/nodes/" + component(node) + "/namespaces/" + component(namespace)
	return n + "/routed-current", t + "/routed-operations/" + component(operation)
}

func routedAssignmentKeys(root string, p domain.RoutedPlanPermit) (string, string) {
	current, operation := routedKeys(root, p.TenantID, p.NodeID, p.NamespaceID, p.OperationID)
	if p.ScopedOperation {
		operation = strings.TrimSuffix(current, "/routed-current") + "/routed-operations/" + component(p.OperationID)
	}
	return current, operation
}

func validRoutedLeaseIDs(leases domain.RoutedPlanLeases) bool {
	if !sandboxNodeID(leases.Prerouting) || !sandboxNodeID(leases.Forwarding) || leases.Prerouting == leases.Forwarding ||
		len(leases.Egresses) > domain.MaxLinuxRoutedEgresses {
		return false
	}
	for i, lease := range leases.Egresses {
		if !sandboxNodeID(lease) || lease == leases.Prerouting || lease == leases.Forwarding || i > 0 && leases.Egresses[i-1] >= lease {
			return false
		}
	}
	return true
}

func routedLeasesMatch(expected domain.RoutedPlanLeases, program domain.LinuxRoutedProgram) bool {
	actual := programRoutedLeases(program)
	return expected.Prerouting == actual.Prerouting && expected.Forwarding == actual.Forwarding && slices.Equal(expected.Egresses, actual.Egresses)
}

func programRoutedLeases(program domain.LinuxRoutedProgram) domain.RoutedPlanLeases {
	egresses := make([]string, 0, 2)
	for _, selection := range program.Routes {
		if !slices.Contains(egresses, selection.EgressLeaseID) {
			egresses = append(egresses, selection.EgressLeaseID)
		}
	}
	// A selector version preinstalls every candidate, so the permit must also
	// lease each candidate that is not currently carrying traffic. Otherwise a
	// verified local switch would use an egress lease the permit never granted.
	for _, group := range program.Selectors {
		for _, candidate := range group.Candidates {
			if !slices.Contains(egresses, candidate.LeaseID) {
				egresses = append(egresses, candidate.LeaseID)
			}
		}
	}
	for _, skipped := range program.UnavailableEgresses {
		if skipped.WireGuard != nil && !slices.Contains(egresses, skipped.LeaseID) {
			egresses = append(egresses, skipped.LeaseID)
		}
	}
	slices.Sort(egresses)
	return domain.RoutedPlanLeases{Prerouting: program.Prerouting.LeaseID, Forwarding: program.Forwarding.LeaseID, Egresses: egresses}
}

func routedPermitExpiry(p domain.RoutedPlanPermit) (time.Time, bool) {
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	return expiry, err == nil && expiry.UTC().Format(time.RFC3339) == p.ExpiresAt &&
		sandboxNodeID(p.TenantID) && sandboxNodeID(p.NodeID) && sandboxNodeID(p.NamespaceID) && sandboxNodeID(p.OperationID) &&
		sandboxNodeID(p.ReleaseResourceID) && validWorkID(p.ReleaseWorkID) && p.TargetRevision > p.ExpectedCurrentRevision &&
		p.InputGeneration != 0 && p.AuthorityGeneration != 0 && p.NodeFence != 0 && p.AuthorityEpoch != "" &&
		validDigest(p.PlanHash) && validDigest(p.ArtifactDigest) && validRoutedLeaseIDs(p.Leases)
}

func currentRoutedPermit(p domain.RoutedPlanPermit, head WriterHead, now time.Time) bool {
	expiry, valid := routedPermitExpiry(p)
	return valid && head.State == "active" && p.AuthorityEpoch == head.Epoch && p.AuthorityGeneration == head.Generation &&
		expiry.After(now) && expiry.Sub(now) <= maxBlockPermitLife
}

func publishedRoutedKeys(root string, permit domain.RoutedPlanPermit) commitKeys {
	return keysFor(root, controller.AtomicCommit{TenantID: permit.TenantID, ResourceID: permit.ReleaseResourceID},
		permit.TargetRevision, permit.ReleaseWorkID)
}

type pinnedRoutedRelease struct {
	raw             []byte
	inputs          domain.CompilationInputs
	releaseRevision int64
	inputFence      string
	conditions      []clientv3.Cmp
}

func (s *Store) pinRoutedRelease(ctx context.Context, keys commitKeys, targetRevision, inputGeneration uint64, tenant, resource, work, planHash, digest string) (pinnedRoutedRelease, error) {
	var empty pinnedRoutedRelease
	inputKey := inputsKey(keys)
	names := append([]string{keys.current}, historyKeys(keys)...)
	names = append(names, inputKey, inputFenceKey(inputKey))
	ops := make([]clientv3.Op, 0, len(names))
	for _, key := range names {
		ops = append(ops, clientv3.OpGet(key))
	}
	reply, err := s.txn(ctx).Then(ops...).Commit()
	if err != nil || !reply.Succeeded {
		return empty, ErrRoutedPermit
	}
	records, err := transactionReads(reply.Responses, len(names))
	if err != nil {
		return empty, ErrRoutedPermit
	}
	pointer, version, artifact := records[0], records[1], records[4]
	publication, published := readPublication(artifact, tenant, resource, work, targetRevision, planHash, digest)
	if !published || publication.InputGeneration != inputGeneration || !durableAuthRecord(pointer, 8<<10) ||
		!durableAuthRecord(version, 2*maxIntentBytes) || pointer.ModRevision != artifact.CreateRevision {
		return empty, ErrRoutedPermit
	}
	current, err := readCurrent(pointer)
	if err != nil || current.Revision != targetRevision || current.WorkID != work ||
		verifyHistory(records[1:5], tenant, resource, targetRevision, work, current.Digest, "") != nil {
		return empty, ErrRoutedPermit
	}
	inputs, err := decodeCompilationInputs(records[5], tenant, resource)
	if err != nil || inputs.Generation != inputGeneration || !durableAuthRecord(records[6], 128) ||
		string(records[6].Value) != inputFenceValue(inputs.Generation, records[5].Value) {
		return empty, ErrRoutedPermit
	}
	raw, ok := s.releaseBytes(ctx, publication)
	if !ok {
		return empty, ErrRoutedPermit
	}
	conditions, err := s.pinCompilationInputs(ctx, inputKey, records[5], inputs.Generation, nil)
	if err != nil {
		return empty, ErrRoutedPermit
	}
	for i, key := range names {
		conditions = append(conditions, recordCondition(key, records[i]))
	}
	return pinnedRoutedRelease{raw: raw, inputs: inputs, releaseRevision: pointer.ModRevision,
		inputFence: string(records[6].Value), conditions: conditions}, nil
}

func (s *Store) readRoutedPublication(ctx context.Context, permit domain.RoutedPlanPermit) (routedRecord, routedDependencyChecks, error) {
	var empty routedRecord
	var checks routedDependencyChecks
	publication, err := s.pinRoutedRelease(ctx, publishedRoutedKeys(s.root, permit), permit.TargetRevision, permit.InputGeneration,
		permit.TenantID, permit.ReleaseResourceID, permit.ReleaseWorkID, permit.PlanHash, permit.ArtifactDigest)
	if err != nil {
		return empty, checks, err
	}
	projected, err := compiler.VerifyLinuxHostArtifact(publication.raw, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.PlanHash)
	mixed := projected.Inputs.CompilerVersion == compiler.MixedRouteReleaseCompiler
	if err != nil || !routedLeasesMatch(permit.Leases, projected.Plan.Program) ||
		!routedInputManifestMatches(projected.Inputs, publication.inputs) || mixed && !permit.ScopedOperation {
		return empty, checks, ErrRoutedPermit
	}
	dependencies, checks, err := s.pinReleaseDependencies(ctx, permit, projected.Plan.PrerequisiteScopes, projected.Steps, mixed)
	if err != nil {
		return empty, checks, errors.Join(ErrRoutedPermit, err)
	}
	checks.conditions = append(publication.conditions, checks.conditions...)
	return routedRecord{RoutedAssignment: RoutedAssignment{Permit: permit, Artifact: projected},
			ReleaseRevision: publication.releaseRevision, InputFence: publication.inputFence, Dependencies: dependencies},
		checks, nil
}

func routedInputManifestMatches(manifest domain.SnapshotManifest, sources domain.CompilationInputs) bool {
	version, err := compiler.ReleaseCompilerVersion(sources.Capabilities)
	if err != nil || manifest.CompilerVersion != version {
		return false
	}
	for _, snapshot := range []domain.Snapshot{sources.Inventory, sources.Capabilities, sources.Sources} {
		if !slices.ContainsFunc(manifest.Snapshots, func(ref domain.SnapshotRef) bool {
			return ref.Kind == snapshot.Kind && ref.Version == snapshot.Version && ref.Digest == snapshot.Digest
		}) {
			return false
		}
	}
	return true
}

func decodeRoutedRecord(kv *mvccpb.KeyValue, tenant, node, namespace string) (routedRecord, bool) {
	var r routedRecord
	if !durableAuthRecord(kv, maxReleaseArtifact) || json.Unmarshal(kv.Value, &r) != nil || r.ReleaseRevision <= 0 ||
		r.InputFence == "" {
		return routedRecord{}, false
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(kv.Value, canonical) {
		return routedRecord{}, false
	}
	p := r.Permit
	_, valid := routedPermitExpiry(p)
	generation, digest, separated := strings.Cut(r.InputFence, ":")
	mixed := r.Artifact.Inputs.CompilerVersion == compiler.MixedRouteReleaseCompiler
	return r, valid && separated && generation == strconv.FormatUint(p.InputGeneration, 10) && validDigest(digest) &&
		(!mixed || p.ScopedOperation) && validRoutedDependencies(r.Artifact.Plan.PrerequisiteScopes, r.Artifact.Steps, mixed, r.Dependencies) &&
		p.TenantID == tenant && p.NodeID == node && p.NamespaceID == namespace
}

func sameDurableAssignment(a, b *mvccpb.KeyValue) bool {
	return durableAuthRecord(a, maxReleaseArtifact) && immutableKV(b) && a.ModRevision == b.ModRevision && bytes.Equal(a.Value, b.Value)
}

func allowedRoutedUpdate(previous, next domain.RoutedPlanPermit) bool {
	if previous.NodeFence == math.MaxUint64 || next.NodeFence != previous.NodeFence+1 ||
		next.AuthorityGeneration < previous.AuthorityGeneration || next.AuthorityGeneration == previous.AuthorityGeneration &&
		next.AuthorityEpoch != previous.AuthorityEpoch || next.ReleaseResourceID != previous.ReleaseResourceID {
		return false
	}
	if next.TargetRevision == previous.TargetRevision {
		return next.ExpectedCurrentRevision == previous.ExpectedCurrentRevision
	}
	return next.TargetRevision > previous.TargetRevision && next.ExpectedCurrentRevision == previous.TargetRevision
}

// IssueRoutedPlan publishes one scoped program with its PlanHash proof. The
// fenced writer reads the unprojected release and frozen inputs.
func (s *Store) IssueRoutedPlan(ctx context.Context, permit domain.RoutedPlanPermit) error {
	return s.issueRoutedPlan(ctx, permit, nil)
}

func (s *Store) issueRoutedPlan(ctx context.Context, permit domain.RoutedPlanPermit, schedulerConditions []clientv3.Cmp) error {
	if s == nil || s.writer == nil || ctx == nil || !currentRoutedPermit(permit, s.writer.head, time.Now()) {
		return ErrRoutedPermit
	}
	assignment, checks, err := s.readRoutedPublication(ctx, permit)
	if err != nil {
		return err
	}
	data, err := json.Marshal(assignment)
	if err != nil || len(data) > maxReleaseArtifact {
		return ErrRoutedPermit
	}
	key, operation := routedAssignmentKeys(s.root, permit)
	indexKey := egressSwitchPlanIndexKey(key)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation), clientv3.OpGet(indexKey)).Commit()
	if err != nil {
		return ErrRoutedPermit
	}
	records, err := transactionReads(reply.Responses, 3)
	if err != nil {
		return ErrRoutedPermit
	}
	current, known, index := records[0], records[1], records[2]
	var currentPlan *routedRecord
	conditions := checks.conditions
	if known != nil {
		if !sameDurableAssignment(current, known) || !bytes.Equal(data, known.Value) {
			return ErrRoutedPermit
		}
	} else if current == nil {
		if permit.NodeFence != 1 || permit.ExpectedCurrentRevision != 0 {
			return ErrRoutedPermit
		}
	} else {
		previous, ok := decodeRoutedRecord(current, permit.TenantID, permit.NodeID, permit.NamespaceID)
		if !ok || !allowedRoutedUpdate(previous.Permit, permit) ||
			!routedLeasesMatch(previous.Permit.Leases, previous.Artifact.Plan.Program) ||
			compiler.VerifyLinuxHostNodeArtifact(previous.Artifact, permit.TenantID, permit.NodeID, permit.NamespaceID, previous.Permit.PlanHash) != nil {
			return ErrRoutedPermit
		}
		currentPlan = &previous
		_, priorOperation := routedAssignmentKeys(s.root, previous.Permit)
		proof, err := s.txn(ctx).If(recordCondition(key, current)).Then(clientv3.OpGet(priorOperation)).Commit()
		if err != nil || !proof.Succeeded {
			return ErrRoutedPermit
		}
		previousProof, err := transactionReads(proof.Responses, 1)
		if err != nil || !sameDurableAssignment(current, previousProof[0]) {
			return ErrRoutedPermit
		}
		conditions = append(conditions, recordCondition(priorOperation, previousProof[0]))
	}
	if !currentRoutedPermit(permit, s.writer.head, time.Now()) {
		return ErrRoutedPermit
	}
	if !checks.fresh() {
		return errors.Join(ErrRoutedPermit, ErrRoutedDependency)
	}
	conditions = append(conditions, recordCondition(key, current), recordCondition(operation, known))
	conditions = append(conditions, clientv3.Compare(clientv3.Version(routeStageAssignmentKey(s.root, permit.RecoveryScope())), "=", 0))
	conditions = append(conditions, schedulerConditions...)
	var txn clientv3.Txn
	if known == nil {
		indexWrites, err := routedEgressPlanIndexWrites(s.root, key, index, currentPlan, permit)
		if err != nil {
			return errors.Join(ErrRoutedPermit, err)
		}
		conditions = append(conditions, recordCondition(indexKey, index))
		ops := append(indexWrites, clientv3.OpPut(key, string(data)), clientv3.OpPut(operation, string(data)),
			clientv3.OpDelete(routedReadyKey(s.root, permit.TenantID, permit.NodeID, permit.NamespaceID)))
		txn = s.txn(ctx).If(conditions...).Then(ops...)
	} else {
		txn = s.txn(ctx).If(conditions...).Then(clientv3.OpGet(key))
	}
	written, err := txn.Commit()
	if err != nil || !written.Succeeded {
		return ErrRoutedPermit
	}
	return nil
}

type RoutedPlanRequest struct {
	TenantID                string                  `json:"tenantId"`
	NodeID                  string                  `json:"nodeId"`
	NamespaceID             string                  `json:"namespaceId"`
	OperationID             string                  `json:"operationId"`
	ScopedOperation         bool                    `json:"scopedOperation,omitempty"`
	NodeFence               uint64                  `json:"nodeFence"`
	ExpectedCurrentRevision uint64                  `json:"expectedCurrentRevision"`
	Leases                  domain.RoutedPlanLeases `json:"leases"`
}

func (a *NodeBlockAuthority) ReadRoutedPlan(ctx context.Context, intent *clientv3.Client, root string, req RoutedPlanRequest) (RoutedAssignment, error) {
	var empty RoutedAssignment
	if a == nil || a.fence == nil || ctx == nil || intent == nil || root == "" || req.NodeFence == 0 ||
		!sandboxNodeID(req.TenantID) || !sandboxNodeID(req.NodeID) || !sandboxNodeID(req.NamespaceID) ||
		!sandboxNodeID(req.OperationID) || !validRoutedLeaseIDs(req.Leases) {
		return empty, ErrRoutedPermit
	}
	s := Store{client: intent, root: root, writer: a.fence}
	key, operation := routedAssignmentKeys(root, domain.RoutedPlanPermit{TenantID: req.TenantID, NodeID: req.NodeID,
		NamespaceID: req.NamespaceID, OperationID: req.OperationID, ScopedOperation: req.ScopedOperation})
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return empty, ErrRoutedPermit
	}
	records, err := transactionReads(reply.Responses, 2)
	if err != nil || !sameDurableAssignment(records[0], records[1]) {
		return empty, ErrRoutedPermit
	}
	assignment, ok := decodeRoutedRecord(records[1], req.TenantID, req.NodeID, req.NamespaceID)
	p := assignment.Permit
	if !ok || p.OperationID != req.OperationID || p.ScopedOperation != req.ScopedOperation ||
		p.NodeFence != req.NodeFence || p.ExpectedCurrentRevision != req.ExpectedCurrentRevision ||
		!currentRoutedPermit(p, a.fence.head, time.Now()) || !routedLeasesMatch(req.Leases, assignment.Artifact.Plan.Program) ||
		!routedLeasesMatch(p.Leases, assignment.Artifact.Plan.Program) ||
		compiler.VerifyLinuxHostNodeArtifact(assignment.Artifact, req.TenantID, req.NodeID, req.NamespaceID, p.PlanHash) != nil {
		return empty, ErrRoutedPermit
	}
	keys := publishedRoutedKeys(root, p)
	inputFence := inputFenceKey(inputsKey(keys))
	conditions := []clientv3.Cmp{recordCondition(key, records[0]), recordCondition(operation, records[1]),
		clientv3.Compare(clientv3.ModRevision(keys.current), "=", assignment.ReleaseRevision),
		clientv3.Compare(clientv3.Value(inputFence), "=", assignment.InputFence),
		clientv3.Compare(clientv3.LeaseValue(inputFence), "=", 0)}
	checks, err := s.recheckReleaseDependencies(ctx, p, assignment.Dependencies)
	if err != nil || !checks.fresh() {
		return empty, errors.Join(ErrRoutedPermit, ErrRoutedDependency)
	}
	conditions = append(conditions, checks.conditions...)
	latest, err := s.txn(ctx).If(conditions...).
		Then(clientv3.OpGet(keys.current)).Commit()
	if err != nil || !latest.Succeeded || !currentRoutedPermit(p, a.fence.head, time.Now()) || !checks.fresh() {
		return empty, ErrRoutedPermit
	}
	pointer, err := transactionReads(latest.Responses, 1)
	if err != nil || !durableAuthRecord(pointer[0], 8<<10) {
		return empty, ErrRoutedPermit
	}
	current, err := readCurrent(pointer[0])
	if err != nil || current.Revision != p.TargetRevision || current.WorkID != p.ReleaseWorkID {
		return empty, ErrRoutedPermit
	}
	return assignment.RoutedAssignment, nil
}
