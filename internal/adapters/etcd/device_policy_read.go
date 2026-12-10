package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) GetDevicePolicyPreparation(ctx context.Context, request controller.AtomicCommit, id string, authorize DevicePolicyAuthorizer) (DevicePolicyPreparationView, error) {
	var empty DevicePolicyPreparationView
	record, err := s.readDevicePolicyJobForActor(ctx, request, id, authorize)
	if err != nil {
		return empty, err
	}
	view, err := s.GetPolicyPreparation(ctx, request, id)
	if err != nil {
		return empty, err
	}
	batch, _ := record.Job.DevicePolicyDeployment()
	out := devicePolicyDeploymentView(view, record.Job.BaseRevision, batch, record.Job.DevicePolicyBatch != nil)
	if view.State == "ready" && record.Fence == request.AuthorizationFence {
		out.Candidate = bytes.Clone(record.Job.Candidate)
	}
	return out, nil
}

type DevicePolicyPublicationCandidate struct {
	Candidate    []byte
	BaseRevision uint64
	Scope        domain.NodeRecoveryScope
	Subject      domain.RoleBindingSubject
	Subjects     []domain.RoleBindingSubject
}

// ReadDevicePolicyPublicationCandidate recovers the exact submitted bytes
// for a lost-response replay. It grants no new publication. A first submit
// still requires a live, verified job in usePolicyPreparation.
func (s *Store) ReadDevicePolicyPublicationCandidate(ctx context.Context, request controller.AtomicCommit, id string, authorize DevicePolicyAuthorizer) (DevicePolicyPublicationCandidate, error) {
	record, err := s.readDevicePolicyJobForActor(ctx, request, id, authorize)
	if err != nil {
		return DevicePolicyPublicationCandidate{}, err
	}
	job := record.Job
	out := DevicePolicyPublicationCandidate{Candidate: bytes.Clone(job.Candidate), BaseRevision: job.BaseRevision, Scope: job.Scope}
	if job.DevicePolicyChange != nil {
		out.Subject = job.DevicePolicyChange.Binding.Subject
	} else {
		for _, row := range job.DevicePolicyBatch.Rows {
			out.Subjects = append(out.Subjects, row.Binding.Subject)
		}
	}
	return out, nil
}

func (s *Store) readDevicePolicyJobForActor(ctx context.Context, request controller.AtomicCommit, id string, authorize DevicePolicyAuthorizer) (preparedPolicyJob, error) {
	var empty preparedPolicyJob
	if s == nil || s.writer == nil || ctx == nil || authorize == nil || !validPolicyPreparationScope(request) || !validDigest(id) {
		return empty, controller.ErrInvalidRequest
	}
	if err := useDevicePolicyGrant(ctx, authorize.AuthorizeCommit, request, request.ResourceID, controller.CommitIntentOperation); err != nil {
		return empty, err
	}
	if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, request, request.ResourceID, domain.AuthOperationIntentRead); err != nil {
		return empty, err
	}
	keys := keysFor(s.root, request, 0, "")
	rows, err := s.readAuthorizedWorkRanges(ctx, request, keys, nil, []clientv3.Op{clientv3.OpGet(policyPreparationPrefix(keys) + "jobs/" + id)})
	if err != nil {
		return empty, err
	}
	record, err := decodePreparationJob(oneWorkListRow(rows[0]), request.TenantID, request.ResourceID, id)
	batch, device := record.Job.DevicePolicyDeployment()
	if err != nil || !device || record.Job.ActorID != request.ActorID {
		return empty, ErrPreparationNotFound
	}
	if err := authorizeDevicePolicyRows(ctx, request, batch, record.Job.DevicePolicyBatch != nil, authorize); err != nil {
		return empty, err
	}
	return record, nil
}

type DevicePolicyRoleDeployment struct {
	Version        domain.RoleBindingVersion
	NodeRevision   uint64
	ResourceID     string
	TargetRevision uint64
	WorkID         string
	PlanHash       string
	Installation   *domain.RoutedWorkStatus
}

type DevicePolicyRoleReadAuthorizer interface {
	AuthorizeIntentRead(context.Context, string, string, string) (controller.CommitAuthorization, error)
}

// LookupDevicePolicyRoleDeployment returns only the actor's exact role and a
// verified native Work projection linked by its authoritative node workspace.
func (s *Store) LookupDevicePolicyRoleDeployment(ctx context.Context, actor string, scope domain.NodeRecoveryScope, subject domain.RoleBindingSubject,
	authorize DevicePolicyRoleReadAuthorizer) (DevicePolicyRoleDeployment, bool, error) {
	var empty DevicePolicyRoleDeployment
	if s == nil || s.writer == nil || ctx == nil || authorize == nil || !sandboxNodeID(actor) || !subject.Valid() ||
		!(domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: subject.IngressPointID}).Valid() ||
		subject.TenantID != scope.TenantID || subject.NodeID != scope.NodeID {
		return empty, false, controller.ErrInvalidRequest
	}
	role := domain.RoleBindingResourceID(subject)
	grant, err := authorize.AuthorizeIntentRead(ctx, actor, scope.TenantID, role)
	if err != nil {
		return empty, false, err
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
		TenantID: scope.TenantID, ActorID: actor, ResourceID: role, Operation: domain.AuthOperationIntentRead}, grant.Decision)
	if err != nil {
		return empty, false, err
	}
	req := controller.AtomicCommit{TenantID: scope.TenantID, ActorID: actor, ResourceID: role, AuthorizationFence: fence}
	keys := keysFor(s.root, req, 0, "")
	key := devicePolicyWorkspaceKey(s.root, scope)
	read, err := s.readAuthorizedWorkRanges(ctx, req, keys, nil, []clientv3.Op{clientv3.OpGet(key)})
	if err != nil {
		return empty, false, err
	}
	row := oneWorkListRow(read[0])
	if row == nil {
		return empty, false, nil
	}
	record, err := decodeDevicePolicyWorkspaceRecord(row)
	if err != nil || record.Scope != scope {
		return empty, false, controller.ErrOutcomeUnknown
	}
	out := DevicePolicyRoleDeployment{NodeRevision: record.Revision}
	index := slices.IndexFunc(record.Roles, func(v domain.RoleBindingVersion) bool { return v.Intent.Subject == subject })
	req.ResourceID = record.PolicyResourceID
	keys = keysFor(s.root, req, 0, "")
	state, err := s.readAuthorityScope(ctx, req, keys, nil, false)
	if err != nil {
		return empty, false, err
	}
	checked, _, workspaceRows, err := s.readDevicePolicyWorkspace(ctx, req, keys, key, devicePolicyOwnerKey(keys), state)
	if err != nil || workspaceRows[0] == nil || workspaceRows[0].ModRevision != row.ModRevision || checked.Revision != record.Revision {
		if err != nil {
			return empty, false, err
		}
		return empty, false, controller.ErrRevisionConflict
	}
	if index < 0 {
		return out, false, nil
	}
	out.Version, out.ResourceID, out.TargetRevision, out.WorkID = checked.Roles[index], checked.PolicyResourceID, checked.TargetRevision, checked.TargetWorkID
	// The enclosing exact role read explicitly authorizes this bounded
	// projection of its linked Work. Full Work routes have their own grant.
	work, found, err := s.LookupWork(ctx, controller.AtomicWorkRead{TenantID: scope.TenantID, ResourceID: out.ResourceID, WorkID: out.WorkID, AuthorizationFence: fence})
	if err != nil || !found || work.Revision != out.TargetRevision || work.PlanHash == "" {
		if err != nil {
			return empty, false, err
		}
		return empty, false, controller.ErrOutcomeUnknown
	}
	read, err = s.readAuthorizedWorkRanges(ctx, req, keys, []clientv3.Cmp{recordCondition(key, row), recordCondition(keys.current, state.currentKV)}, []clientv3.Op{clientv3.OpGet(key, clientv3.WithKeysOnly())})
	if err != nil || len(read) != 1 {
		if err != nil {
			return empty, false, err
		}
		return empty, false, controller.ErrOutcomeUnknown
	}
	out.PlanHash, out.Installation = work.PlanHash, work.Installation
	return out, true, nil
}

func (s *Store) devicePolicyMatchesActivePublication(ctx context.Context, request controller.AtomicCommit, state authoritySnapshot, current domain.CompilationInputs) bool {
	keys := keysFor(s.root, request, state.current.Revision, state.current.WorkID)
	var release releaseRecord
	for _, record := range state.references {
		if record.key == releaseKey(keys) && record.kv != nil {
			if decode(record.kv.Value, &release) != nil {
				return false
			}
			break
		}
	}
	if release.InputGeneration != current.Generation || release.WorkID != state.current.WorkID || release.TenantID != request.TenantID || release.ResourceID != request.ResourceID {
		return false
	}
	artifact, valid := s.releaseBytes(ctx, release)
	if !valid {
		return false
	}
	scope, valid := compiler.PolicyPreparationScope(current)
	if !valid {
		return false
	}
	if local, err := compiler.VerifyPFContinuationLocalRelease(artifact, request.TenantID, request.ResourceID, release.PlanHash); err == nil {
		return local.Scope == scope && local.Revision == state.current.Revision && local.InputGeneration == current.Generation &&
			local.CandidateDigest == state.current.Digest
	}
	var capability []byte
	switch version, _ := compiler.ReleaseCompilerVersion(current.Capabilities); version {
	case compiler.LinuxDevicePolicyReleaseCompiler, compiler.LinuxDevicePolicySelectorReleaseCompiler:
		stagedScope := stageProjectionScope(scope, string(compiler.RoutePlatformLinux))
		projection, err := compiler.ProjectStagedRouteNodeArtifact(artifact, scope.TenantID, stagedScope, release.PlanHash)
		if err != nil {
			return false
		}
		projected, _, err := compiler.VerifyStagedRouteNodeArtifact(projection, scope.TenantID, stagedScope, domain.ActivateIngress, release.PlanHash)
		var active compiler.LinuxDevicePolicyCapabilities
		return err == nil && projected.Linux != nil && routedInputManifestMatches(projected.Inputs, current) &&
			json.Unmarshal(current.Capabilities.Content, &active) == nil && compiler.LinuxRoutedProgramDigest(projected.Linux.Program) == active.ProgramDigest
	case compiler.OpenWrtPolicyReleaseCompiler:
		plan, err := compiler.VerifyOpenWrtPolicyRelease(artifact, scope.TenantID, release.PlanHash)
		if err != nil {
			return false
		}
		capability, _ = json.Marshal(plan.NativePlan)
	case compiler.OPNsensePolicyReleaseCompiler:
		projected, err := compiler.ProjectOPNsenseRouteArtifact(artifact, scope.TenantID, scope.NodeID, scope.NamespaceID, release.PlanHash)
		var active compiler.OPNsensePolicyCapabilities
		if err != nil || projected.Plan.Policy == nil || !routedInputManifestMatches(projected.Inputs, current) ||
			json.Unmarshal(current.Capabilities.Content, &active) != nil {
			return false
		}
		// The release manifest binds the enrolled execution proof in the
		// input snapshot. The native policy projection carries only its PF plan.
		capability, _ = json.Marshal(compiler.OPNsensePolicyCapabilities{SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema,
			Preparation: *projected.Plan.Policy, EnrolledExecutionVerified: active.EnrolledExecutionVerified})
	default:
		return false
	}
	return bytes.Equal(current.Capabilities.Content, capability)
}
