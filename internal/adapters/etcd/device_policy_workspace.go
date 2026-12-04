package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type DevicePolicyAuthorizer interface {
	AuthorizeCommit(context.Context, string, string, string) (controller.CommitAuthorization, error)
	AuthorizeIntentRead(context.Context, string, string, string) (controller.CommitAuthorization, error)
	AuthorizeInventoryObservationRead(context.Context, string, string, string) (controller.CommitAuthorization, error)
}

type DevicePolicyPreparationView struct {
	PolicyPreparationView
	Candidate     []byte
	BaseRevision  uint64
	NodeRevision  uint64
	RoleRevision  uint64
	RoleRevisions []DevicePolicyRoleRevision
}

type resolvedDevicePolicy struct {
	projection compiler.DevicePolicyPreparation
	batch      domain.DevicePolicyDeploymentBatch
	roles      []domain.RoleBindingVersion
	egresses   []domain.DevicePolicyRoleEgress
	guards     []clientv3.Cmp
	workspace  string
	owner      string
	ownerNew   bool
}

func devicePolicyWorkspaceKey(root string, scope domain.NodeRecoveryScope) string {
	return root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) +
		"/namespaces/" + component(scope.NamespaceID) + "/device-policy"
}

func devicePolicyOwnerKey(keys commitKeys) string { return keys.current + "-device-policy-owner" }

func devicePolicyWorkspaceRevision(key string, revision uint64) string {
	return key + "/versions/" + strconv.FormatUint(revision, 10)
}

// StartDevicePolicyPreparation resolves the role using the same authority
// snapshot consumed by ordinary native policy publication. It only stores a
// pending job. The workspace advances with the final ordinary commit.
func (s *Store) StartDevicePolicyPreparation(ctx context.Context, request controller.AtomicCommit, operation string, change domain.DevicePolicyDeploymentChange, authorize DevicePolicyAuthorizer) (DevicePolicyPreparationView, error) {
	return s.startDevicePolicyDeployment(ctx, request, operation, change.Batch(), false, authorize)
}

// StartDevicePolicyBatchPreparation produces one signed candidate for the
// entire node deployment and does not retain a successful subset of rows.
func (s *Store) StartDevicePolicyBatchPreparation(ctx context.Context, request controller.AtomicCommit, operation string, batch domain.DevicePolicyDeploymentBatch, authorize DevicePolicyAuthorizer) (DevicePolicyPreparationView, error) {
	return s.startDevicePolicyDeployment(ctx, request, operation, batch, true, authorize)
}

func (s *Store) startDevicePolicyDeployment(ctx context.Context, request controller.AtomicCommit, operation string, batch domain.DevicePolicyDeploymentBatch, explicitBatch bool, authorize DevicePolicyAuthorizer) (DevicePolicyPreparationView, error) {
	var empty DevicePolicyPreparationView
	if s == nil || s.writer == nil || ctx == nil || !validPolicyPreparationScope(request) ||
		!batch.Valid() || batch.Scope.TenantID != request.TenantID || authorize == nil {
		return empty, controller.ErrInvalidRequest
	}
	if err := useDevicePolicyGrant(ctx, authorize.AuthorizeCommit, request, request.ResourceID, controller.CommitIntentOperation); err != nil {
		return empty, err
	}
	if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, request, request.ResourceID, domain.AuthOperationIntentRead); err != nil {
		return empty, err
	}
	if err := authorizeDevicePolicyRows(ctx, request, batch, explicitBatch, authorize); err != nil {
		return empty, err
	}
	// An explicit batch authorizes the selected rows above. Previously
	// approved unselected roles retain their immutable policy pins.
	var canRead func(string) error
	if !explicitBatch {
		canRead = func(resource string) error {
			return useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, request, resource, domain.AuthOperationIntentRead)
		}
	}
	resolved, err := s.resolveDevicePolicyChange(ctx, request, batch, explicitBatch, canRead, authorize)
	if err != nil {
		return empty, err
	}
	raw, err := json.Marshal(resolved.projection)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	request.Content = resolved.projection.Intent.Content
	var single *domain.DevicePolicyDeploymentChange
	var combined *domain.DevicePolicyDeploymentBatch
	batch = resolved.batch
	if explicitBatch {
		combined = &batch
	} else {
		only := batch.Rows[0]
		single = &domain.DevicePolicyDeploymentChange{
			Scope: batch.Scope, ExpectedNodeRevision: batch.ExpectedNodeRevision, TemplateGeneration: batch.TemplateGeneration,
			ExpectedRoleRevision: only.ExpectedRoleRevision, Binding: only.Binding,
		}
	}
	job, err := s.startPolicyPreparation(ctx, request, operation, policyPreparationSpec{
		projection: raw, change: single, batch: combined, pins: resolved.guards,
	})
	if err != nil {
		return empty, fmt.Errorf("record device preparation: %w", err)
	}
	out := devicePolicyDeploymentView(job, request.ExpectedRevision, batch, explicitBatch)
	out.Candidate = request.Content
	return out, nil
}

type deviceAuthorizationFunc func(context.Context, string, string, string) (controller.CommitAuthorization, error)

func useDevicePolicyGrant(ctx context.Context, load deviceAuthorizationFunc, request controller.AtomicCommit, resource, operation string) error {
	grant, err := load(ctx, request.ActorID, request.TenantID, resource)
	if err != nil {
		return err
	}
	pin, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
		TenantID: request.TenantID, ActorID: request.ActorID, ResourceID: resource, Operation: operation}, grant.Decision)
	if err != nil {
		return err
	}
	if pin != request.AuthorizationFence {
		return controller.ErrAuthorizationChanged
	}
	return nil
}

func (s *Store) resolveDevicePolicyChange(ctx context.Context, request controller.AtomicCommit, batch domain.DevicePolicyDeploymentBatch, explicitBatch bool,
	canRead func(string) error, authorize DevicePolicyAuthorizer) (resolvedDevicePolicy, error) {
	var empty resolvedDevicePolicy
	batch, err := batch.Canonical()
	if err != nil || batch.Scope.TenantID != request.TenantID {
		return empty, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, request, 0, "")
	active, activePins, err := s.readCompilationScope(ctx, request, keys, request.ExpectedRevision)
	if err != nil {
		return empty, fmt.Errorf("read active deployment inputs: %w", err)
	}
	scope, supported := compiler.PolicyPreparationScope(active)
	if !supported || scope != batch.Scope || active.Generation == 0 {
		return empty, devicePolicyUnavailable("node has no verified native deployment template")
	}
	_, issuerPins, err := s.admitPolicyPreparation(ctx, scope, policyPreparationPlatform(active), true)
	if err != nil {
		return empty, err
	}
	activePins = append(activePins, issuerPins...)
	ownerPins, matches, err := s.pinDevicePolicyTargetOwner(ctx, request, scope)
	if err != nil {
		return empty, err
	}
	var continuation *pfContinuationBasis
	if !matches {
		basis, pins, err := s.pinDevicePolicyContinuation(ctx, request, scope, batch.Rows[0].Binding.Subject)
		if err != nil {
			return empty, publicPFContinuationError(err)
		}
		if basis == nil {
			return empty, ErrDevicePolicyTargetOccupied
		}
		continuation, ownerPins = basis, pins
	}
	activePins = append(activePins, ownerPins...)
	state, err := s.readAuthorityScope(ctx, request, keys, nil, false)
	if err != nil {
		return empty, err
	}
	if state.current.Revision != request.ExpectedRevision {
		return empty, controller.ErrRevisionConflict
	}
	if state.current.Revision > 0 && !state.currentPublished {
		return empty, devicePolicyUnavailable("a verified native predecessor is required before changing this resource")
	}
	if state.current.Revision > 0 && !s.devicePolicyMatchesActivePublication(ctx, request, state, active) {
		return empty, devicePolicyUnavailable("registered inputs no longer match the current native publication")
	}
	workspaceKey, ownerKey := devicePolicyWorkspaceKey(s.root, scope), devicePolicyOwnerKey(keys)
	workspace, owner, rows, err := s.readDevicePolicyWorkspace(ctx, request, keys, workspaceKey, ownerKey, state)
	if err != nil {
		return empty, fmt.Errorf("read prior device bindings: %w", err)
	}
	if workspace.Revision != batch.ExpectedNodeRevision {
		return empty, controller.ErrRevisionConflict
	}
	templateGeneration := batch.TemplateGeneration
	if workspace.Revision != 0 {
		if templateGeneration != 0 && templateGeneration != workspace.TemplateGeneration {
			return empty, controller.ErrRevisionConflict
		}
		templateGeneration = workspace.TemplateGeneration
	}
	if templateGeneration == 0 {
		templateGeneration = active.Generation
	}
	batch.TemplateGeneration = templateGeneration
	templateKey := inputGenerationKey(inputsKey(keys), templateGeneration)
	templateRows, err := s.readAuthorizedWorkRanges(ctx, request, keys, activePins, []clientv3.Op{clientv3.OpGet(templateKey)})
	if err != nil {
		return empty, err
	}
	templateRow := oneWorkListRow(templateRows[0])
	template, err := decodeCompilationInputs(templateRow, request.TenantID, request.ResourceID)
	if err != nil || template.Generation != templateGeneration || !immutableKV(templateRow) {
		return empty, devicePolicyUnavailable("the pinned native template is missing")
	}
	if workspace.Revision != 0 && digestBytes(templateRow.Value) != workspace.TemplateDigest {
		return empty, controller.ErrOutcomeUnknown
	}

	positions, changed, rolePins, err := s.replaceDevicePolicyRoles(ctx, workspace.Roles, batch, explicitBatch)
	if err != nil {
		return empty, fmt.Errorf("read selected device revisions: %w", err)
	}

	pins := append(activePins, scopeConditions(keys, state)...)
	pins = append(pins, rolePins...)
	pins = append(pins, recordCondition(workspaceKey, rows[0]), recordCondition(ownerKey, rows[1]), recordCondition(templateKey, templateRow))
	if workspace.Revision == 0 {
		pins = append(pins, clientv3.Compare(clientv3.Version(workspaceKey+"/versions/"), "=", 0).WithPrefix())
	}
	cache := map[domain.RoleBindingPolicy]domain.Snapshot{}
	egressIDs := map[domain.RoleBindingPolicy][]string{}
	var resolver deviceEgressResolution
	var registered []domain.DevicePolicyRoleEgress
	deviceBindings := make([]compiler.DevicePolicyBinding, 0, len(positions))
	for _, version := range positions {
		if !version.Intent.Managed {
			continue
		}
		subject := version.Intent.Subject
		native, guards, err := s.pinDevicePolicyFacts(ctx, version)
		if err != nil {
			return empty, devicePolicyRowError(explicitBatch && changed[subject], subject, err)
		}
		pins = append(pins, guards...)
		native, err = resolveDevicePolicyNativeClassifier(native, template)
		if err != nil {
			return empty, devicePolicyRowError(explicitBatch && changed[subject], subject, err)
		}
		policy := *version.Intent.Policy
		frozen, found := cache[policy]
		if !found {
			if canRead != nil {
				if err := canRead(policy.ResourceID); err != nil {
					return empty, err
				}
			}
			authorized := request
			authorized.PolicyReadFence = request.AuthorizationFence
			var guards []clientv3.Cmp
			frozen, guards, err = s.readBindingPolicy(ctx, authorized, policy)
			if err != nil {
				return empty, devicePolicyRowError(explicitBatch && changed[subject], subject, err)
			}
			cache[policy] = frozen
			pins = append(pins, guards...)
			analysis, err := compiler.AnalyzePolicyDraftSnapshot(request.TenantID, frozen)
			if err != nil {
				return empty, devicePolicyRowError(explicitBatch && changed[subject], subject, controller.RejectCompilation(err))
			}
			egressIDs[policy] = compiler.DevicePolicyRegisteredEgressIDs(analysis.Resolved.Policy)
		}
		if continuation != nil {
			if err := validatePFContinuationDeviceSources(continuation.meshSources, native); err != nil {
				return empty, devicePolicyRowError(explicitBatch && changed[subject], subject, err)
			}
		}
		native.Policy = frozen
		if ids := egressIDs[policy]; len(ids) != 0 {
			if resolver.paths == nil {
				if err := resolver.load(scope, template); err != nil {
					return empty, controller.RejectCompilation(err)
				}
			}
			guards, err := s.freezeDevicePolicyRegisteredEgresses(ctx, request, &resolver, &native, ids, workspace, changed[subject], authorize)
			if err != nil {
				return empty, devicePolicyRowError(explicitBatch && changed[subject], subject, err)
			}
			pins = append(pins, guards...)
			for _, path := range native.RegisteredEgresses {
				registered = append(registered, domain.DevicePolicyRoleEgress{Subject: subject, Resolution: path})
			}
		}
		deviceBindings = append(deviceBindings, native)
	}
	if workspace.Revision == 0 && state.current.Revision > 0 && !devicePolicyCoversExistingClassifiers(active, deviceBindings) {
		return empty, devicePolicyUnavailable("switching an existing deployment would remove other managed devices")
	}
	deployment, err := compiler.ComposeDevicePolicyDeployment(scope, deviceBindings, nil)
	if err != nil {
		return empty, controller.RejectCompilation(err)
	}
	var projection compiler.DevicePolicyPreparation
	if len(deviceBindings) == 0 && workspace.Revision > 0 && state.current.Revision > 0 {
		projection, err = compiler.BuildDevicePolicyRemovalPreparation(deployment, active, template)
	} else {
		projection, err = compiler.BuildDevicePolicyPreparationFromTemplate(deployment, active, template)
	}
	if errorsIsDeviceRemoval(err) {
		return empty, devicePolicyUnavailable("last device unbinding requires a verified native lease cleanup")
	}
	if err != nil {
		return empty, controller.RejectCompilation(err)
	}
	if continuation != nil {
		if projection.OPNsense == nil {
			return empty, controller.RejectCompilation(domain.ErrPFContinuationInactive)
		}
		projection.OPNsense.Continuation = &continuation.preflight
	}
	return resolvedDevicePolicy{projection: projection, batch: batch, roles: positions, egresses: registered, guards: uniqueDevicePolicyGuards(pins),
		workspace: workspaceKey, owner: ownerKey, ownerNew: owner == nil}, nil
}

func (s *Store) readDevicePolicyWorkspace(ctx context.Context, request controller.AtomicCommit, keys commitKeys, key, ownerKey string, state authoritySnapshot) (
	domain.DevicePolicyWorkspace, *mvccpb.KeyValue, []*mvccpb.KeyValue, error,
) {
	var record domain.DevicePolicyWorkspace
	response, err := s.readAuthorizedWorkRanges(ctx, request, keys, scopeConditions(keys, state),
		[]clientv3.Op{clientv3.OpGet(key), clientv3.OpGet(ownerKey)})
	if err != nil {
		return record, nil, nil, err
	}
	rows := []*mvccpb.KeyValue{oneWorkListRow(response[0]), oneWorkListRow(response[1])}
	if rows[0] == nil && rows[1] == nil {
		return record, nil, rows, nil
	}
	record, err = decodeDevicePolicyWorkspaceRecord(rows[0])
	if err != nil || !durableAuthRecord(rows[1], 256) || !immutableKV(rows[1]) || record.PolicyResourceID != request.ResourceID ||
		key != devicePolicyWorkspaceKey(s.root, record.Scope) || string(rows[1].Value) != digestBytes([]byte(key)) ||
		record.TargetRevision != state.current.Revision || record.TargetDigest != state.current.Digest || record.TargetWorkID != state.current.WorkID ||
		state.currentKV == nil || rows[0].ModRevision != state.currentKV.ModRevision {
		return domain.DevicePolicyWorkspace{}, nil, nil, controller.ErrOutcomeUnknown
	}
	historicalKey := devicePolicyWorkspaceRevision(key, record.Revision)
	historical, err := s.readAuthorizedWorkRanges(ctx, request, keys,
		[]clientv3.Cmp{recordCondition(key, rows[0]), recordCondition(ownerKey, rows[1]), recordCondition(keys.current, state.currentKV)}, []clientv3.Op{clientv3.OpGet(historicalKey)})
	if err != nil {
		return domain.DevicePolicyWorkspace{}, nil, nil, err
	}
	copy := oneWorkListRow(historical[0])
	if !immutableKV(copy) || copy.CreateRevision != rows[0].ModRevision || !bytes.Equal(copy.Value, rows[0].Value) {
		return domain.DevicePolicyWorkspace{}, nil, nil, controller.ErrOutcomeUnknown
	}
	return record, rows[1], rows, nil
}

func decodeDevicePolicyWorkspaceRecord(row *mvccpb.KeyValue) (domain.DevicePolicyWorkspace, error) {
	var record domain.DevicePolicyWorkspace
	if !durableAuthRecord(row, maxCompilationInputs) || !validJSONUnicode(row.Value) || json.Unmarshal(row.Value, &record) != nil || !record.Valid() {
		return domain.DevicePolicyWorkspace{}, controller.ErrOutcomeUnknown
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(row.Value, canonical) {
		return domain.DevicePolicyWorkspace{}, controller.ErrOutcomeUnknown
	}
	return record, nil
}

// prepareDevicePolicyPublication re-resolves the original signed change with
// current facts and returns writes for the ordinary policy commit transaction.
func (s *Store) prepareDevicePolicyPublication(ctx context.Context, request controller.AtomicCommit, job domain.PolicyPreparationJob, next uint64, workID string) ([]clientv3.Cmp, []clientv3.Op, error) {
	pending, device := job.DevicePolicyDeployment()
	if !device {
		return nil, nil, controller.ErrInvalidRequest
	}
	resolved, err := s.resolveDevicePolicyChange(ctx, request, pending, job.DevicePolicyBatch != nil, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	witness, err := json.Marshal(resolved.projection)
	if err != nil || !bytes.Equal(witness, job.DevicePolicy) || !bytes.Equal(resolved.projection.Intent.Content, job.Candidate) {
		return nil, nil, controller.ErrPlanConflict
	}
	record := domain.DevicePolicyWorkspace{Scope: pending.Scope, PolicyResourceID: request.ResourceID, Revision: pending.ExpectedNodeRevision + 1,
		TargetRevision: next, TargetDigest: digestBytes(job.Candidate), TargetWorkID: workID,
		TemplateGeneration: pending.TemplateGeneration, TemplateDigest: resolved.projection.TemplateDigest, Roles: resolved.roles,
		RegisteredEgresses: resolved.egresses}
	value, err := json.Marshal(record)
	if err != nil || !record.Valid() || len(value) > maxCompilationInputs {
		return nil, nil, controller.ErrInvalidRequest
	}
	historical := devicePolicyWorkspaceRevision(resolved.workspace, record.Revision)
	guards := append(resolved.guards, recordCondition(historical, nil))
	writes := []clientv3.Op{clientv3.OpPut(resolved.workspace, string(value)), clientv3.OpPut(historical, string(value))}
	if resolved.ownerNew {
		writes = append(writes, clientv3.OpPut(resolved.owner, digestBytes([]byte(resolved.workspace))))
	}
	return guards, writes, nil
}

func (s *Store) devicePolicyPublicationGuard(ctx context.Context, request controller.AtomicCommit) ([]clientv3.Cmp, error) {
	keys := keysFor(s.root, request, 0, "")
	owner := devicePolicyOwnerKey(keys)
	seal := devicePolicyTargetSealKey(keys)
	rows, err := s.readAuthorizedWorkRanges(ctx, request, keys, nil, []clientv3.Op{clientv3.OpGet(owner), clientv3.OpGet(seal)})
	if err != nil {
		return nil, err
	}
	if oneWorkListRow(rows[0]) != nil || oneWorkListRow(rows[1]) != nil {
		return nil, devicePolicyUnavailable("edit devices through the node deployment workspace")
	}
	return []clientv3.Cmp{recordCondition(owner, nil), recordCondition(seal, nil)}, nil
}

func uniqueDevicePolicyGuards(guards []clientv3.Cmp) []clientv3.Cmp {
	seen := make(map[string]bool, len(guards))
	out := make([]clientv3.Cmp, 0, len(guards))
	for i := range guards {
		raw, err := (*etcdserverpb.Compare)(&guards[i]).Marshal()
		if err != nil || !seen[string(raw)] {
			out = append(out, guards[i])
			seen[string(raw)] = true
		}
	}
	return out
}

func devicePolicyUnavailable(details string) error {
	return controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unsupported-capability", Field: "binding", Details: details})
}

func errorsIsDeviceRemoval(err error) bool { return err == compiler.ErrDevicePolicyRemovalRequired }

func nativeConfigKey(value, prefix string) (string, bool) {
	key, found := strings.CutPrefix(value, prefix)
	return key, found && key != ""
}
