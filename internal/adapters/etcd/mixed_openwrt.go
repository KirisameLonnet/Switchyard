package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrMeshOpenWrtPreparationRequired = errors.New("current native OpenWrt mesh preparation required")

func (s *Store) StartOpenWrtMeshPreparation(ctx context.Context, policy controller.AtomicCommit, operation string, path compiler.MeshRouteInput) (PolicyPreparationView, error) {
	var empty PolicyPreparationView
	if path.PendingOpenWrt == nil || !path.PendingOpenWrt.Valid() || path.Request.TenantID != policy.TenantID ||
		path.Request.Exit.Scope.TenantID != policy.TenantID || path.EgressID != path.PendingOpenWrt.EgressID ||
		path.BaseRevision != policy.ExpectedRevision {
		return empty, controller.ErrInvalidRequest
	}
	scope := path.Request.Exit.Scope
	target := policy
	target.ResourceID, target.ExpectedRevision = domain.EnrolledPolicyTargetResourceID(scope), 0
	guards, local, err := s.pinOpenWrtLocalCheckpoint(ctx, policy, scope)
	if err != nil {
		return empty, err
	}
	guards, err = s.pinMeshPolicyForPreparation(ctx, policy, scope, guards)
	if err != nil {
		return empty, err
	}
	if path.Rebind != nil {
		pins, err := s.meshRebindGuards(ctx, policy, []compiler.MeshRouteInput{path}, false)
		if err != nil {
			return empty, err
		}
		guards = append(guards, pins...)
	}
	terminal := *path.PendingOpenWrt
	terminal.PolicyResourceID, terminal.PolicyRevision = policy.ResourceID, policy.ExpectedRevision
	terminal.WithdrawSources = path.WithdrawOpenWrt
	target.ExpectedRevision = local.bind(&terminal)
	if policy.ExpectedRevision != 0 {
		projected, proof, pins, err := s.pinMeshInstalledPreparation(ctx, policy, scope, compiler.RoutePlatformOpenWrt, guards)
		if err != nil {
			return empty, err
		}
		guards = pins
		if projected.OpenWrt != nil {
			if !reflect.DeepEqual(projected.OpenWrt.MeshLocalNeutral, local.proof) || !reflect.DeepEqual(projected.OpenWrt.MeshLocalActive, local.active) {
				return empty, preparationRequired()
			}
			terminal.Predecessor, terminal.Prior = &proof, &projected.OpenWrt.Preparation
			terminal.PreservePriorRoutes = true
			successor, retirementPins, err := s.pinPFScopeRetirementSuccessor(ctx, scope, proof)
			if err != nil {
				return empty, err
			}
			terminal.PFRetirement = successor
			guards = append(guards, retirementPins...)
		}
	}
	target.Content, err = compiler.OpenWrtMeshIntent(policy.TenantID, terminal)
	if err != nil {
		return empty, controller.ErrInvalidRequest
	}
	return s.startPolicyPreparation(ctx, target, operation, policyPreparationSpec{openWrt: &terminal, pins: guards})
}

type openWrtLocalCheckpoint struct {
	proof    *domain.SignedOpenWrtRoutedInstallation
	template []byte
	active   *domain.OpenWrtPolicyCandidate
}

func (c openWrtLocalCheckpoint) bind(p *domain.OpenWrtMeshPreparation) uint64 {
	if c.proof == nil {
		return 0
	}
	p.LocalNeutral, p.SealedTemplate = c.proof, c.template
	if c.active != nil {
		p.LocalSources = uint32(len(c.active.Program.Routing.ManagedSources))
		p.LocalRoutes = uint32(len(c.active.Paths))
	}
	return c.proof.Installation.Permit.TargetRevision
}

func (s *Store) pinOpenWrtLocalCheckpoint(ctx context.Context, policy controller.AtomicCommit, scope domain.NodeRecoveryScope) ([]clientv3.Cmp, openWrtLocalCheckpoint, error) {
	var empty openWrtLocalCheckpoint
	target := policy
	target.ResourceID, target.ExpectedRevision = domain.EnrolledPolicyTargetResourceID(scope), 0
	auth, err := authorizer.New(s)
	if err != nil {
		return nil, empty, controller.ErrAuthorizationUnknown
	}
	if err := useDevicePolicyGrant(ctx, auth.AuthorizeCommit, target, target.ResourceID, controller.CommitIntentOperation); err != nil {
		return nil, empty, err
	}
	if err := useDevicePolicyGrant(ctx, auth.AuthorizeIntentRead, target, target.ResourceID, domain.AuthOperationIntentRead); err != nil {
		return nil, empty, err
	}
	keys := keysFor(s.root, target, 0, "")
	state, err := s.readAuthorityScope(ctx, target, keys, nil, false)
	if err != nil {
		return nil, empty, err
	}
	if state.current.Revision == 0 {
		pins, err := s.pinMeshNativeTarget(ctx, policy, scope)
		return pins, empty, err
	}
	pins, owned, err := s.pinSealedDevicePolicyTarget(ctx, target, scope, false)
	if err != nil || !owned {
		return nil, empty, errors.Join(ErrDevicePolicyTargetOccupied, err)
	}
	if !state.currentPublished {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	inputs, basis, err := s.readCompilationScope(ctx, target, keys, state.current.Revision)
	if err != nil {
		return nil, empty, err
	}
	var current compiler.OpenWrtPolicyCapabilities
	if !s.devicePolicyMatchesActivePublication(ctx, target, state, inputs) ||
		json.Unmarshal(inputs.Capabilities.Content, &current) != nil || !compiler.ValidOpenWrtPolicyPreparation(current.Preparation) ||
		current.MeshLocalNeutral != nil || current.MeshLocalActive != nil || current.MeshRetirementOf != "" ||
		current.Preparation.Candidate.Program.RemovalOf != current.Model.RemovalOf {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	candidate := current.Preparation.Candidate
	if current.Model.RemovalOf == "" && (len(candidate.Program.Routing.ManagedSources) == 0 ||
		candidate.Program.DNS != nil || candidate.PreviousDNS != nil || current.Preparation.DNS != nil) {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	scoped, err := s.enrolledNativePolicyStore(ctx, scope, target.ResourceID, "", domain.NodeEnrollmentOpenWrt, false)
	if err != nil {
		return nil, empty, err
	}
	_, watermark := openWrtRoutedReceiptKeys(s.root, scope, "")
	template := inputGenerationKey(inputsKey(keys), 1)
	pins = append(pins, basis...)
	pins = append(pins, recordCondition(keys.current, state.currentKV))
	view, err := scoped.txn(ctx).If(uniqueDevicePolicyGuards(pins)...).Then(clientv3.OpGet(watermark), clientv3.OpGet(template)).Commit()
	if err != nil || !view.Succeeded {
		return nil, empty, controller.ErrRevisionConflict
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil {
		return nil, empty, err
	}
	var proof domain.SignedOpenWrtRoutedInstallation
	if !durableAuthRecord(rows[0], maxRoutedReceipt) || decode(rows[0].Value, &proof) != nil || !validOpenWrtRoutedReceipt(proof, scoped.writer.head, scope) {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	p := proof.Installation.Permit
	if p.ReleaseResourceID != target.ResourceID || p.ReleaseWorkID != state.current.WorkID || p.TargetRevision != state.current.Revision ||
		p.InputGeneration != inputs.Generation || proof.Installation.DefinitionsDigest != current.Preparation.CandidateDefinitionsDigest {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	history, _ := openWrtRoutedReceiptKeys(s.root, scope, p.OperationID)
	receipt, err := scoped.txn(ctx).If(recordCondition(watermark, rows[0])).Then(clientv3.OpGet(history)).Commit()
	if err != nil || !receipt.Succeeded {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	old, err := transactionReads(receipt.Responses, 1)
	if err != nil || !immutableKV(old[0]) || !sameDurableAssignment(rows[0], old[0]) {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	released, err := scoped.pinRoutedRelease(ctx, publishedBlockKeys(s.root, p), p.TargetRevision, p.InputGeneration,
		scope.TenantID, target.ResourceID, p.ReleaseWorkID, p.PlanHash, p.ArtifactDigest)
	if err != nil {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	native, err := compiler.ProjectOpenWrtPolicyArtifact(released.raw, scope, p.PlanHash)
	if err != nil || !reflect.DeepEqual(native.Plan, current) {
		return nil, empty, ErrDevicePolicyTargetOccupied
	}
	baseline, err := decodeCompilationInputs(rows[1], scope.TenantID, target.ResourceID)
	if err != nil {
		return nil, empty, err
	}
	pins = append(pins, recordCondition(watermark, rows[0]), recordCondition(template, rows[1]), recordCondition(history, old[0]))
	pins = append(pins, scoped.enrollment.guards...)
	pins = append(pins, released.conditions...)
	local := openWrtLocalCheckpoint{proof: &proof, template: baseline.Capabilities.Content}
	if current.Model.RemovalOf == "" {
		local.active = &candidate
	}
	return uniqueDevicePolicyGuards(pins), local, nil
}

func (s *Store) pinMeshPolicyForPreparation(ctx context.Context, policy controller.AtomicCommit, scope domain.NodeRecoveryScope, ownerPins []clientv3.Cmp) ([]clientv3.Cmp, error) {
	ownerKey := meshRoutingOwnerKey(s.root, scope.NodeID, scope.NamespaceID)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(ownerKey)).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return nil, err
	}
	if !matchesMeshRoutingOwner(rows[0], policy) {
		return nil, ErrDevicePolicyTargetOccupied
	}
	keys := keysFor(s.root, policy, 0, "")
	_, guards, err := s.readCompilationScope(ctx, policy, keys, policy.ExpectedRevision)
	if err != nil {
		return nil, err
	}
	_, revision, err := s.pinPreparationHead(ctx, keys, policy, nil)
	if err != nil {
		return nil, err
	}
	guards = append(guards, revision, recordCondition(ownerKey, rows[0]))
	return append(guards, ownerPins...), nil
}

func hasOpenWrtTerminal(path compiler.MeshRouteInput) bool {
	return observedOpenWrtTerminalDigest(path, "")
}

func observedOpenWrtTerminalDigest(path compiler.MeshRouteInput, digest string) bool {
	for _, report := range path.Reports {
		if report.Signer.Scope != path.Request.Exit.Scope {
			continue
		}
		for _, view := range report.Observations {
			if view.LastObservation != nil && view.LastObservation.Observation.Source.Kind == domain.InventoryOpenWrtNetifd &&
				slices.ContainsFunc(view.LastObservation.Observation.Snapshot.Forwarding, func(sample domain.InventoryForwardingSample) bool {
					return sample.OutgoingID == path.Request.Exit.InterfaceID && sample.Source == path.Request.Class.Source.First &&
						sample.Destination == path.Request.Class.Destination.First && sample.Model == domain.InventoryForwardingOpenWrtTerminalModel &&
						(digest == "" || sample.NativeSHA256 == digest)
				}) {
				return true
			}
		}
	}
	return false
}

func (s *Store) loadMeshOpenWrtPreparation(ctx context.Context, req controller.AtomicCommit, scope domain.NodeRecoveryScope, withdrawn []domain.MeshDeviceSource,
) (compiler.OpenWrtPolicyCapabilities, []clientv3.Cmp, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	capabilities, pins, err := s.loadMeshNativePreparation(ctx, req, scope, domain.NodeEnrollmentOpenWrt, withdrawn)
	if err != nil {
		return empty, nil, err
	}
	var policy compiler.OpenWrtPolicyCapabilities
	if json.Unmarshal(capabilities, &policy) != nil || !policy.EnrolledExecutionVerified ||
		policy.Model.NodeID != scope.NodeID || policy.Model.NamespaceID != scope.NamespaceID || policy.Model.OwnerTenant != scope.TenantID {
		return empty, nil, preparationRequired()
	}
	start := policy.OpenWrtMeshFirstRoute()
	if len(policy.Preparation.Candidate.Paths) <= start || slices.ContainsFunc(policy.Preparation.Candidate.Paths[start:], func(path domain.OpenWrtPolicyRouteLease) bool {
		return !path.VerifyFW4Forwarding
	}) {
		return empty, nil, preparationRequired()
	}
	return policy, pins, nil
}

func (s *Store) loadMeshNativePreparation(ctx context.Context, req controller.AtomicCommit, scope domain.NodeRecoveryScope,
	platform domain.NodeEnrollmentPlatform, withdrawn []domain.MeshDeviceSource,
) ([]byte, []clientv3.Cmp, error) {
	resource := domain.EnrolledPolicyTargetResourceID(scope)
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}, 0, "")
	prefix := policyPreparationPrefix(keys)
	slotKey := prefix + "current"
	head, err := s.txn(ctx).Then(clientv3.OpGet(slotKey)).Commit()
	if err != nil {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(head.Responses, 1)
	if err != nil || !durableAuthRecord(rows[0], 64) || !validDigest(string(rows[0].Value)) {
		return nil, nil, preparationRequired()
	}
	slot := recordCondition(slotKey, rows[0])
	id := string(rows[0].Value)
	jobKey, resultKey := prefix+"jobs/"+id, prefix+"results/"+id
	loaded, err := s.txn(ctx).If(slot).Then(clientv3.OpGet(jobKey), clientv3.OpGet(resultKey)).Commit()
	if err != nil {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	if !loaded.Succeeded {
		return nil, nil, meshEvidenceChanged()
	}
	rows, err = transactionReads(loaded.Responses, 2)
	if err != nil {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	record, err := decodePreparationJob(rows[0], scope.TenantID, resource, id)
	job := record.Job
	var pins []clientv3.Cmp
	if err != nil || job.Scope != scope || job.ActorID != req.ActorID || record.Fence != req.AuthorizationFence ||
		job.Admission == nil || job.Admission.Platform != platform || !job.LiveAt(time.Now()) {
		return nil, nil, preparationRequired()
	}
	if platform == domain.NodeEnrollmentOpenWrt && (job.OpenWrtMesh == nil || job.OpenWrtMesh.PolicyResourceID != req.ResourceID ||
		job.OpenWrtMesh.PolicyRevision != req.ExpectedRevision || !slices.Equal(job.OpenWrtMesh.WithdrawSources, withdrawn)) {
		return nil, nil, preparationRequired()
	}
	if platform == domain.NodeEnrollmentOpenWrt && job.OpenWrtMesh.Predecessor != nil && !job.OpenWrtMesh.RetireTerminal {
		successor, retirementPins, err := s.pinPFScopeRetirementSuccessor(ctx, scope, *job.OpenWrtMesh.Predecessor)
		if err != nil || !reflect.DeepEqual(successor, job.OpenWrtMesh.PFRetirement) {
			return nil, nil, preparationRequired()
		}
		pins = append(pins, retirementPins...)
	}
	if platform == domain.NodeEnrollmentOPNsense && (req.ExpectedRevision != 0 || job.OPNsenseMesh != nil) && (job.OPNsenseMesh == nil ||
		job.OPNsenseMesh.PolicyResourceID != req.ResourceID || job.OPNsenseMesh.PolicyRevision != req.ExpectedRevision ||
		!slices.EqualFunc(job.OPNsenseMesh.WithdrawSources, withdrawn, func(native domain.OPNsensePolicySource, selected domain.MeshDeviceSource) bool {
			return native.SubjectID == selected.SubjectID && native.Source.Addr() == selected.Address && native.Source.Bits() == selected.Address.BitLen()
		})) {
		return nil, nil, preparationRequired()
	}
	pins = append(pins, pfFirstMeshPreparationGuards(s.root, scope, job.OPNsenseMesh)...)
	signer, signerPins, err := s.policyPreparationSigner(ctx, scope, job.Admission, "")
	if err != nil {
		return nil, nil, err
	}
	pins = append(pins, signerPins...)
	proof, err := verifyPreparationResult(job, rows[1], signer)
	if err != nil || proof.Result.FailureCode != "" {
		return nil, nil, preparationRequired()
	}
	pins = append(pins, slot, recordCondition(jobKey, rows[0]), recordCondition(resultKey, rows[1]))
	_, version, err := s.pinPreparationHead(ctx, keys, jobScope(record), pins)
	if err != nil {
		return nil, nil, err
	}
	return proof.Result.Capabilities, append(pins, version), nil
}
