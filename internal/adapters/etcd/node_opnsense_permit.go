package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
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

var ErrOPNsensePermit = errors.New("OPNsense assignment is stale or not authorized for this node scope")

type OPNsenseAssignment struct {
	UnconfirmedInitial bool                          `json:"-"`
	Permit             domain.OPNsensePlanPermit     `json:"permit"`
	Artifact           compiler.OPNsenseNodeArtifact `json:"artifact"`
}

type opnsenseRecord struct {
	OPNsenseAssignment
	ReleaseRevision int64              `json:"releaseModRevision"`
	InputFence      string             `json:"inputFence"`
	Dependencies    []routedDependency `json:"dependencies,omitempty"`
}

type OPNsensePlanRequest struct {
	domain.NodeRecoveryScope
	OperationID             string                     `json:"operationId"`
	NodeFence               uint64                     `json:"nodeFence"`
	ExpectedCurrentRevision uint64                     `json:"expectedCurrentRevision"`
	Leases                  []domain.OPNsenseRuleLease `json:"leases"`
}

func opnsenseAssignmentKeys(root string, scope domain.NodeRecoveryScope, operation string) (string, string) {
	prefix := root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) + "/namespaces/" + component(scope.NamespaceID)
	return prefix + "/opnsense-current", prefix + "/opnsense-operations/" + component(operation)
}

func validOPNsenseRequest(req OPNsensePlanRequest) bool {
	if !sandboxNodeID(req.TenantID) || !sandboxNodeID(req.NodeID) || !sandboxNodeID(req.NamespaceID) ||
		!sandboxNodeID(req.OperationID) || req.NodeFence == 0 || len(req.Leases) == 0 {
		return false
	}
	for i, lease := range req.Leases {
		if !lease.Valid() || i > 0 && req.Leases[i-1].UUID >= lease.UUID {
			return false
		}
	}
	return true
}

func opnsensePermitRequest(p domain.OPNsensePlanPermit) OPNsensePlanRequest {
	return OPNsensePlanRequest{NodeRecoveryScope: p.NodeRecoveryScope, OperationID: p.OperationID, NodeFence: p.NodeFence,
		ExpectedCurrentRevision: p.ExpectedCurrentRevision, Leases: p.Leases}
}

func opnsensePermitExpiry(p domain.OPNsensePlanPermit) (time.Time, bool) {
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	return expiry, err == nil && expiry.UTC().Format(time.RFC3339) == p.ExpiresAt && validOPNsenseRequest(opnsensePermitRequest(p)) &&
		sandboxNodeID(p.ReleaseResourceID) && validWorkID(p.ReleaseWorkID) && p.TargetRevision > p.ExpectedCurrentRevision &&
		p.InputGeneration != 0 && p.AuthorityGeneration != 0 && sandboxNodeID(p.AuthorityEpoch) && validDigest(p.PlanHash) && validDigest(p.ArtifactDigest)
}

func currentOPNsensePermit(p domain.OPNsensePlanPermit, head WriterHead, now time.Time) bool {
	expiry, valid := opnsensePermitExpiry(p)
	return valid && activeOPNsensePermitScope(p, head) && expiry.After(now) && expiry.Sub(now) <= maxBlockPermitLife
}

func activeOPNsensePermitScope(p domain.OPNsensePlanPermit, head WriterHead) bool {
	_, registered := head.routedSigner(p.NodeRecoveryScope)
	return registered && head.State == "active" && p.AuthorityEpoch == head.Epoch && p.AuthorityGeneration == head.Generation
}

func opnsenseLeasesMatch(leases []domain.OPNsenseRuleLease, plan compiler.OPNsenseNativePlan) bool {
	actual := opnsensePlanLeases(plan)
	return len(actual) != 0 && slices.Equal(leases, actual)
}

func opnsensePlanLeases(plan compiler.OPNsenseNativePlan) []domain.OPNsenseRuleLease {
	if plan.Policy != nil {
		lease := plan.Policy.Program.Model.Lease
		return []domain.OPNsenseRuleLease{{UUID: lease.AnchorUUID, Lease: lease.ID}}
	}
	actual := make([]domain.OPNsenseRuleLease, 0, len(plan.Routes))
	for _, route := range plan.Routes {
		if len(route.Candidates) == 0 {
			return nil
		}
		rule := route.Candidates[0].Evidence.Rule
		actual = append(actual, domain.OPNsenseRuleLease{UUID: rule.UUID, Lease: rule.Lease})
	}
	slices.SortFunc(actual, func(a, b domain.OPNsenseRuleLease) int { return strings.Compare(a.UUID, b.UUID) })
	return actual
}

func opnsensePublicationKeys(root string, p domain.OPNsensePlanPermit) commitKeys {
	return keysFor(root, controller.AtomicCommit{TenantID: p.TenantID, ResourceID: p.ReleaseResourceID}, p.TargetRevision, p.ReleaseWorkID)
}

func decodeOPNsenseRecord(kv *mvccpb.KeyValue, scope domain.NodeRecoveryScope) (opnsenseRecord, bool) {
	var row opnsenseRecord
	if !durableAuthRecord(kv, maxReleaseArtifact) || json.Unmarshal(kv.Value, &row) != nil || row.ReleaseRevision <= 0 {
		return opnsenseRecord{}, false
	}
	canonical, err := json.Marshal(row)
	if err != nil || !bytes.Equal(kv.Value, canonical) {
		return opnsenseRecord{}, false
	}
	p := row.Permit
	_, valid := opnsensePermitExpiry(p)
	generation, digest, separated := strings.Cut(row.InputFence, ":")
	mixed := row.Artifact.Inputs.CompilerVersion == compiler.MixedRouteReleaseCompiler
	return row, valid && p.NodeRecoveryScope == scope && separated && generation == strconv.FormatUint(p.InputGeneration, 10) && validDigest(digest) &&
		opnsenseLeasesMatch(p.Leases, row.Artifact.Plan) && compiler.VerifyOPNsenseNodeArtifact(row.Artifact, p.TenantID, p.NodeID, p.NamespaceID, p.PlanHash) == nil &&
		validRoutedDependencies(row.Artifact.Plan.PrerequisiteScopes, row.Artifact.Steps, mixed, row.Dependencies)
}

func allowedOPNsenseUpdate(previous, next domain.OPNsensePlanPermit) bool {
	if previous.NodeFence == math.MaxUint64 || next.NodeFence != previous.NodeFence+1 || next.AuthorityGeneration != previous.AuthorityGeneration ||
		next.AuthorityEpoch != previous.AuthorityEpoch || next.ReleaseResourceID != previous.ReleaseResourceID {
		return false
	}
	if next.TargetRevision == previous.TargetRevision {
		return next.ExpectedCurrentRevision == previous.ExpectedCurrentRevision
	}
	return next.TargetRevision > previous.TargetRevision && next.TargetRevision-previous.TargetRevision == 1 &&
		next.ExpectedCurrentRevision == previous.TargetRevision && next.PlanHash != previous.PlanHash
}

// IssueOPNsensePlan pins the immutable release and frozen input generation
// before storing a scoped program with its immutable operation proof.
func (s *Store) IssueOPNsensePlan(ctx context.Context, p domain.OPNsensePlanPermit) error {
	return s.issueOPNsensePlan(ctx, p, nil)
}

func (s *Store) issueOPNsensePlan(ctx context.Context, p domain.OPNsensePlanPermit, schedulerConditions []clientv3.Cmp) error {
	if s == nil || s.writer == nil || ctx == nil || !currentOPNsensePermit(p, s.writer.head, time.Now()) {
		return ErrOPNsensePermit
	}
	scope := p.NodeRecoveryScope
	release, err := s.pinRoutedRelease(ctx, opnsensePublicationKeys(s.root, p), p.TargetRevision, p.InputGeneration,
		p.TenantID, p.ReleaseResourceID, p.ReleaseWorkID, p.PlanHash, p.ArtifactDigest)
	if err != nil {
		return ErrOPNsensePermit
	}
	artifact, err := compiler.ProjectOPNsenseRouteArtifact(release.raw, p.TenantID, p.NodeID, p.NamespaceID, p.PlanHash)
	if err != nil || !opnsenseLeasesMatch(p.Leases, artifact.Plan) || !routedInputManifestMatches(artifact.Inputs, release.inputs) {
		return ErrOPNsensePermit
	}
	mixed := artifact.Inputs.CompilerVersion == compiler.MixedRouteReleaseCompiler
	dependencies, checks, err := s.pinReleaseDependencies(ctx, opnsenseDependencyIdentity(p), artifact.Plan.PrerequisiteScopes, artifact.Steps, mixed)
	if err != nil {
		return errors.Join(ErrOPNsensePermit, err)
	}
	record := opnsenseRecord{OPNsenseAssignment: OPNsenseAssignment{Permit: p, Artifact: artifact},
		ReleaseRevision: release.releaseRevision, InputFence: release.inputFence, Dependencies: dependencies}
	data, err := json.Marshal(record)
	if err != nil || len(data) > maxReleaseArtifact {
		return ErrOPNsensePermit
	}
	key, operation := opnsenseAssignmentKeys(s.root, scope, p.OperationID)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return ErrOPNsensePermit
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return ErrOPNsensePermit
	}
	current, known := rows[0], rows[1]
	conditions := release.conditions
	switch {
	case known != nil:
		if !sameDurableAssignment(current, known) || !bytes.Equal(known.Value, data) {
			return ErrOPNsensePermit
		}
	case current == nil:
		if p.NodeFence != 1 || p.ExpectedCurrentRevision != 0 {
			return ErrOPNsensePermit
		}
	default:
		previous, valid := decodeOPNsenseRecord(current, scope)
		if !valid || !allowedOPNsenseUpdate(previous.Permit, p) {
			return ErrOPNsensePermit
		}
		_, priorOperation := opnsenseAssignmentKeys(s.root, scope, previous.Permit.OperationID)
		prior, err := s.txn(ctx).If(recordCondition(key, current)).Then(clientv3.OpGet(priorOperation)).Commit()
		if err != nil || !prior.Succeeded {
			return ErrOPNsensePermit
		}
		proof, err := transactionReads(prior.Responses, 1)
		if err != nil || !sameDurableAssignment(current, proof[0]) {
			return ErrOPNsensePermit
		}
		conditions = append(conditions, recordCondition(priorOperation, proof[0]))
	}
	confirmed, _, err := s.opnsenseActivationConditions(ctx, p)
	if err != nil {
		return ErrOPNsensePermit
	}
	conditions = append(conditions, confirmed...)
	if !currentOPNsensePermit(p, s.writer.head, time.Now()) {
		return ErrOPNsensePermit
	}
	if !checks.fresh() {
		return errors.Join(ErrOPNsensePermit, ErrRoutedDependency)
	}
	conditions = append(conditions, checks.conditions...)
	conditions = append(conditions, recordCondition(key, current), recordCondition(operation, known))
	conditions = append(conditions, clientv3.Compare(clientv3.Version(routeStageAssignmentKey(s.root, scope)), "=", 0))
	txn := s.txn(ctx).If(append(conditions, schedulerConditions...)...)
	if known == nil {
		txn = txn.Then(clientv3.OpPut(key, string(data)), clientv3.OpPut(operation, string(data)))
	} else {
		txn = txn.Then(clientv3.OpGet(key))
	}
	result, err := txn.Commit()
	if err != nil || !result.Succeeded {
		return ErrOPNsensePermit
	}
	return nil
}

// ReadOPNsensePlan requires only the scope's two assignments, the release
// pointer and the input fence. The node does not need the unprojected artifact.
func (a *NodeBlockAuthority) ReadOPNsensePlan(ctx context.Context, intent *clientv3.Client, root string, req OPNsensePlanRequest) (OPNsenseAssignment, error) {
	result, err := a.readOPNsensePlan(ctx, intent, root, req, false)
	return result.OPNsenseAssignment, err
}

type ConfirmedOPNsenseAssignment struct {
	OPNsenseAssignment
	Receipt domain.SignedOPNsenseInstallation
}

// ReadConfirmedOPNsensePlan authorizes current native readback against the
// durable confirmation, independently of the expired activation window.
func (a *NodeBlockAuthority) ReadConfirmedOPNsensePlan(ctx context.Context, intent *clientv3.Client, root string, req OPNsensePlanRequest) (ConfirmedOPNsenseAssignment, error) {
	return a.readOPNsensePlan(ctx, intent, root, req, true)
}

func (a *NodeBlockAuthority) readOPNsensePlan(ctx context.Context, intent *clientv3.Client, root string, req OPNsensePlanRequest, confirmed bool) (ConfirmedOPNsenseAssignment, error) {
	if a == nil || a.fence == nil || ctx == nil || intent == nil || !validAuthorityPath(root) || !validOPNsenseRequest(req) {
		return ConfirmedOPNsenseAssignment{}, ErrOPNsensePermit
	}
	s := Store{client: intent, root: root, writer: a.fence}
	return s.readOPNsenseAssignment(ctx, req, confirmed)
}

func (s *Store) readOPNsenseAssignment(ctx context.Context, req OPNsensePlanRequest, confirmed bool) (ConfirmedOPNsenseAssignment, error) {
	var empty ConfirmedOPNsenseAssignment
	root, head := s.root, s.writer.head
	key, operation := opnsenseAssignmentKeys(root, req.NodeRecoveryScope, req.OperationID)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return empty, ErrOPNsensePermit
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil || !sameDurableAssignment(rows[0], rows[1]) {
		return empty, ErrOPNsensePermit
	}
	assignment, valid := decodeOPNsenseRecord(rows[1], req.NodeRecoveryScope)
	p := assignment.Permit
	authorized := func() bool {
		if confirmed {
			return activeOPNsensePermitScope(p, head)
		}
		return currentOPNsensePermit(p, head, time.Now())
	}
	if !valid || p.OperationID != req.OperationID || p.NodeFence != req.NodeFence || p.ExpectedCurrentRevision != req.ExpectedCurrentRevision ||
		!slices.Equal(p.Leases, req.Leases) || !authorized() {
		return empty, ErrOPNsensePermit
	}
	keys := opnsensePublicationKeys(root, p)
	inputFence := inputFenceKey(inputsKey(keys))
	names := []string{keys.current}
	if confirmed {
		history, watermark := opnsenseReceiptKeys(root, p.NodeRecoveryScope, p.OperationID)
		names = append(names, history, watermark)
	}
	conditions := []clientv3.Cmp{recordCondition(key, rows[0]), recordCondition(operation, rows[1]),
		clientv3.Compare(clientv3.ModRevision(keys.current), "=", assignment.ReleaseRevision),
		clientv3.Compare(clientv3.Value(inputFence), "=", assignment.InputFence), clientv3.Compare(clientv3.LeaseValue(inputFence), "=", 0)}
	var dependencies routedDependencyChecks
	unconfirmed := false
	if !confirmed {
		conditions = append(conditions, recordCondition(routeStageAssignmentKey(root, p.NodeRecoveryScope), nil))
		baseline, initial, err := s.opnsenseActivationConditions(ctx, p)
		if err != nil {
			return empty, ErrOPNsensePermit
		}
		unconfirmed = initial
		conditions = append(conditions, baseline...)
		dependencies, err = s.recheckReleaseDependencies(ctx, opnsenseDependencyIdentity(p), assignment.Dependencies)
		if err != nil || !dependencies.fresh() {
			return empty, errors.Join(ErrOPNsensePermit, ErrRoutedDependency)
		}
		conditions = append(conditions, dependencies.conditions...)
	}
	latest, err := s.txn(ctx).If(conditions...).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !latest.Succeeded || !authorized() || !dependencies.fresh() {
		return empty, ErrOPNsensePermit
	}
	pointer, err := transactionReads(latest.Responses, len(names))
	if err != nil || !durableAuthRecord(pointer[0], 8<<10) {
		return empty, ErrOPNsensePermit
	}
	current, err := readCurrent(pointer[0])
	if err != nil || current.Revision != p.TargetRevision || current.WorkID != p.ReleaseWorkID {
		return empty, ErrOPNsensePermit
	}
	result := ConfirmedOPNsenseAssignment{OPNsenseAssignment: assignment.OPNsenseAssignment}
	result.UnconfirmedInitial = unconfirmed
	if confirmed {
		history, watermark := pointer[1], pointer[2]
		receipt, valid := decodeOPNsenseReceipt(history, head, req.NodeRecoveryScope)
		if !valid || !sameDurableAssignment(watermark, history) || history.CreateRevision <= rows[1].CreateRevision ||
			!reflect.DeepEqual(receipt.Installation.Permit, p) {
			return empty, ErrOPNsensePermit
		}
		result.Receipt = receipt
	}
	return result, nil
}
