package etcd

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// An enrolled worker can act only on its verified deployment target. Pins are
// compared alongside the independent authority mirror in each transaction.
type enrolledPolicyExecutionFence struct {
	guards     []clientv3.Cmp
	expiresAt  time.Time
	disabled   bool
	historical bool
	platform   domain.NodeEnrollmentPlatform
}

func (f *enrolledPolicyExecutionFence) live() bool {
	return f.historical || f.connected()
}

func (f *enrolledPolicyExecutionFence) connected() bool {
	return !f.disabled && time.Now().Before(f.expiresAt)
}

func (s *Store) enrolledOPNsensePolicyStore(ctx context.Context, scope domain.NodeRecoveryScope,
	resource, certificate string, historical bool,
) (*Store, error) {
	return s.enrolledNativePolicyStore(ctx, scope, resource, certificate, domain.NodeEnrollmentOPNsense, historical)
}

func (s *Store) enrolledNativePolicyStore(ctx context.Context, scope domain.NodeRecoveryScope,
	resource, certificate string, platform domain.NodeEnrollmentPlatform, historical bool,
) (*Store, error) {
	if s == nil || s.writer == nil || ctx == nil || !validEnrolledDeploymentResource(scope.TenantID, resource) ||
		certificate != "" && !validDigest(certificate) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	if _, static := s.writer.head.routedSigner(scope); static {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	var node domain.NodeEnrollment
	var guards []clientv3.Cmp
	var err error
	if certificate == "" {
		node, guards, err = s.nodeEnrollmentForScope(ctx, scope)
	} else {
		node, guards, err = s.servedEnrollmentForCertificate(ctx, certificate)
	}
	if err != nil {
		return nil, err
	}
	if node.Authority != s.IdentityAuthority() || node.Scope != scope || !enrolledPolicyPlatform(node.Spec.Platform) ||
		platform != "" && platform != node.Spec.Platform ||
		node.CurrentCertificate == nil || !historical && node.State(time.Now()) != "connected" ||
		certificate != "" && node.CurrentCertificate.SHA256() != certificate {
		return nil, domain.ErrNodeEnrollmentDenied
	}

	keys := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}, 0, "")
	names := []string{devicePolicyTargetNodeKey(s.root, scope), devicePolicyTargetSealKey(keys),
		inputGenerationKey(inputsKey(keys), 1)}
	reply, err := s.txn(ctx).If(guards...).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return nil, err
	}
	if !reply.Succeeded {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	rows, err := transactionReads(reply.Responses, len(names))
	if err != nil {
		return nil, err
	}
	owner, seal, inputs := rows[0], rows[1], rows[2]
	record, valid := decodeDevicePolicyTargetOwner(owner, scope)
	if !valid || record.ResourceID != resource || !sameDurableAssignment(owner, seal) || !immutableKV(inputs) ||
		inputs.ModRevision != owner.ModRevision || record.InputDigest != digestBytes(inputs.Value) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	for i, name := range names {
		guards = append(guards, recordCondition(name, rows[i]))
	}

	// The independent recovery head and its digest remain unchanged. This
	// scoped copy supplements signature lookup for this exact enrolled policy.
	fence := *s.writer
	fence.head.RoutedSigners = append(slices.Clone(s.writer.head.RoutedSigners), node.ReceiptSigner())
	scoped := *s
	scoped.writer = &fence
	scoped.enrollment = &enrolledPolicyExecutionFence{guards: guards, expiresAt: node.CurrentCertificate.ExpiresAt,
		disabled: node.Disabled, historical: historical, platform: node.Spec.Platform}
	return &scoped, nil
}

func validEnrolledDeploymentResource(tenant, resource string) bool {
	return domain.ValidPolicyPackageScope(tenant, resource) && !domain.IsManagedPolicyPackageID(resource)
}

func enrolledPolicyPlatform(platform domain.NodeEnrollmentPlatform) bool {
	return platform == domain.NodeEnrollmentLinux || platform == domain.NodeEnrollmentOPNsense || platform == domain.NodeEnrollmentOpenWrt
}

func verifiedEnrolledExecutionPlatform(inputs domain.CompilationInputs) domain.NodeEnrollmentPlatform {
	platform := policyPreparationPlatform(inputs)
	switch platform {
	case domain.NodeEnrollmentLinux:
		var capability compiler.LinuxDevicePolicyCapabilities
		if json.Unmarshal(inputs.Capabilities.Content, &capability) == nil && validDigest(capability.ProgramDigest) {
			return platform
		}
	case domain.NodeEnrollmentOPNsense:
		var capability compiler.OPNsensePolicyCapabilities
		if json.Unmarshal(inputs.Capabilities.Content, &capability) == nil && capability.EnrolledExecutionVerified {
			return platform
		}
	case domain.NodeEnrollmentOpenWrt:
		var capability compiler.OpenWrtPolicyCapabilities
		if json.Unmarshal(inputs.Capabilities.Content, &capability) == nil && capability.EnrolledExecutionVerified {
			return platform
		}
	}
	return ""
}

func (s *Store) EnrolledNativePolicyTarget(ctx context.Context, scope domain.NodeRecoveryScope) (string, error) {
	resource := domain.EnrolledPolicyTargetResourceID(scope)
	if resource == "" {
		return "", domain.ErrNodeEnrollmentDenied
	}
	node, guards, err := s.nodeEnrollmentForScope(ctx, scope)
	if err != nil {
		return "", err
	}
	if !enrolledPolicyPlatform(node.Spec.Platform) || node.Authority != s.IdentityAuthority() || node.State(time.Now()) != "connected" {
		return "", domain.ErrNodeEnrollmentDenied
	}
	key := nodeEnrollmentKey(s.root, scope.TenantID, node.ID)
	current, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return "", err
	}
	if !current.Succeeded {
		return "", domain.ErrNodeEnrollmentDenied
	}
	return resource, nil
}

// EnrolledOPNsensePolicyAssignment is the bounded encoding carried over the
// enrolled-node mTLS listener. No database credentials or unscoped artifact
// are included.
type EnrolledOPNsensePolicyAssignment struct {
	Permit             domain.OPNsensePlanPermit          `json:"permit"`
	Artifact           compiler.OPNsenseNodeArtifact      `json:"artifact"`
	UnconfirmedInitial bool                               `json:"unconfirmedInitial,omitempty"`
	Receipt            *domain.SignedOPNsenseInstallation `json:"receipt,omitempty"`
}

func (s *Store) PollEnrolledDevicePolicyInstall(ctx context.Context, scope domain.NodeRecoveryScope, certificate, resource, operation string) ([]byte, error) {
	if certificate == "" || operation != "" && !sandboxNodeID(operation) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	scoped, err := s.enrolledNativePolicyStore(ctx, scope, resource, certificate, "", false)
	if err != nil {
		return nil, err
	}
	if scoped.enrollment.platform == domain.NodeEnrollmentOPNsense || scoped.enrollment.platform == domain.NodeEnrollmentOpenWrt {
		key := routeStageAssignmentKey(s.root, scope)
		result, err := scoped.txn(ctx).Then(clientv3.OpGet(key)).Commit()
		if err != nil {
			return nil, err
		}
		rows, err := transactionReads(result.Responses, 1)
		if err != nil || rows[0] != nil {
			return nil, err
		}
	}
	if operation == "" && resource == domain.EnrolledPolicyTargetResourceID(scope) {
		if _, err := scoped.ReconcileRoutedResource(ctx, RoutedResourceScope{TenantID: scope.TenantID, ResourceID: resource}); err != nil {
			return nil, err
		}
	}
	if scoped.enrollment.platform == domain.NodeEnrollmentLinux {
		return nil, nil // Linux claims each stage over the routed receipt service.
	}
	if scoped.enrollment.platform == domain.NodeEnrollmentOpenWrt {
		return scoped.pollEnrolledOpenWrtPolicy(ctx, scope, resource, operation)
	}
	cursor, err := newOPNsensePolicyFeed(scoped, scope, nil).Read(ctx)
	if err != nil || cursor.Request == nil {
		return nil, err
	}
	if operation != "" && cursor.Request.OperationID != operation {
		return nil, nil
	}
	assignment, err := scoped.readOPNsenseAssignment(ctx, *cursor.Request, cursor.Confirmed)
	if err != nil {
		return nil, err
	}
	if !validEnrolledOPNsensePolicyAssignment(assignment, resource) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	reply := EnrolledOPNsensePolicyAssignment{
		Permit: assignment.Permit, Artifact: assignment.Artifact, UnconfirmedInitial: assignment.UnconfirmedInitial,
	}
	if cursor.Confirmed {
		reply.Receipt = &assignment.Receipt
	}
	wire, err := json.Marshal(reply)
	if err != nil || len(wire) > domain.EnrolledPolicyAssignmentLimit {
		return nil, ErrOPNsensePermit
	}
	return wire, nil
}

func validEnrolledOPNsensePolicyAssignment(assignment ConfirmedOPNsenseAssignment, resource string) bool {
	return assignment.Permit.ReleaseResourceID == resource &&
		assignment.Artifact.Inputs.CompilerVersion == compiler.OPNsensePolicyReleaseCompiler &&
		assignment.Artifact.Plan.Policy != nil
}

func (s *Store) enrolledOPNsenseReportStore(ctx context.Context, scope domain.NodeRecoveryScope,
	certificate string, permit domain.OPNsensePlanPermit,
) (*Store, error) {
	if scope != permit.NodeRecoveryScope || certificate == "" {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	scoped, err := s.enrolledOPNsensePolicyStore(ctx, scope, permit.ReleaseResourceID, certificate, false)
	if err != nil {
		return nil, err
	}
	_, key := opnsenseAssignmentKeys(s.root, scope, permit.OperationID)
	got, err := scoped.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(got.Responses, 1)
	if err != nil {
		return nil, err
	}
	assigned, valid := decodeOPNsenseRecord(rows[0], scope)
	if !valid || !immutableKV(rows[0]) || !reflect.DeepEqual(assigned.Permit, permit) ||
		!validEnrolledOPNsensePolicyAssignment(ConfirmedOPNsenseAssignment{OPNsenseAssignment: assigned.OPNsenseAssignment}, permit.ReleaseResourceID) {
		return nil, ErrOPNsensePermit
	}
	scoped.enrollment.guards = append(scoped.enrollment.guards, recordCondition(key, rows[0]))
	return scoped, nil
}

func (s *Store) RecordEnrolledOPNsenseInstallation(ctx context.Context, scope domain.NodeRecoveryScope,
	certificate string, proof domain.SignedOPNsenseInstallation,
) error {
	scoped, err := s.enrolledOPNsenseReportStore(ctx, scope, certificate, proof.Installation.Permit)
	if err != nil {
		return err
	}
	return scoped.RecordOPNsenseInstallation(ctx, proof)
}

func (s *Store) RecordEnrolledOPNsenseReadiness(ctx context.Context, scope domain.NodeRecoveryScope,
	certificate string, proof domain.SignedOPNsenseReadiness,
) error {
	scoped, err := s.enrolledOPNsenseReportStore(ctx, scope, certificate, proof.Observation.Permit)
	if err != nil {
		return err
	}
	return scoped.RecordOPNsenseReadiness(ctx, proof)
}

func (s *Store) RecordEnrolledOPNsenseConflict(ctx context.Context, scope domain.NodeRecoveryScope,
	certificate string, proof domain.SignedOPNsenseConflict,
) error {
	scoped, err := s.enrolledOPNsenseReportStore(ctx, scope, certificate, proof.Observation.Permit)
	if err != nil {
		return err
	}
	return scoped.RecordOPNsenseConflict(ctx, proof)
}
