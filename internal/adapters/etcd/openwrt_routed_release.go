package etcd

import (
	"context"
	"encoding/json"
	"errors"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// pinNativePolicyPublication binds domain group authorization and existing
// OpenWrt prerequisites to the same compare set as the policy publication.
func (s *Store) pinNativePolicyPublication(ctx context.Context, request controller.AtomicCommit, generation uint64,
	artifact []byte, planHash string,
) ([]clientv3.Cmp, error) {
	tenant, resource, expectedRevision := request.TenantID, request.ResourceID, request.ExpectedRevision
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(artifact, &header) != nil {
		return nil, controller.ErrPlanRejected
	}
	if header.SchemaVersion == compiler.MixedRoutePlanSchemaV3 {
		groups, err := compiler.StagedPFDomainGroups(artifact, tenant, planHash)
		if err != nil {
			return nil, controller.ErrPlanRejected
		}
		return s.pinPolicyDNSGroups(ctx, request, groups, nil)
	}
	if header.SchemaVersion == compiler.OPNsensePolicyReleaseSchema {
		plans, err := compiler.OPNsenseRouteReleasePlans(artifact, tenant, planHash)
		if err != nil || len(plans) != 1 || plans[0].Policy == nil {
			return nil, controller.ErrPlanRejected
		}
		dns := plans[0].Policy.Program.DNS
		if dns == nil {
			return nil, nil
		}
		return s.pinPolicyDNSGroups(ctx, request, dns.Groups, nil)
	}
	if header.SchemaVersion == compiler.OpenWrtPolicyReleaseSchema {
		r, err := compiler.VerifyOpenWrtPolicyRelease(artifact, tenant, planHash)
		if err != nil {
			return nil, controller.ErrPlanRejected
		}
		p := domain.InitialBlockPermit{TenantID: tenant, NodeID: r.NativePlan.Model.NodeID, NamespaceID: r.NativePlan.Model.NamespaceID, LeaseID: r.NativePlan.Model.Lease.LeaseID, ReleaseResourceID: resource, PreviousRevision: expectedRevision}
		reader := s
		if scope := p.RecoveryScope(); expectedRevision != 0 {
			if _, static := s.writer.head.routedSigner(scope); !static {
				reader, err = s.enrolledNativePolicyStore(ctx, scope, resource, "", domain.NodeEnrollmentOpenWrt, false)
				if err != nil {
					return nil, err
				}
			}
		}
		_, conditions, err := reader.pinOpenWrtPolicyBase(ctx, p, r.NativePlan.Preparation)
		if err == nil && reader.enrollment != nil {
			conditions = append(conditions, reader.enrollment.guards...)
		}
		if err != nil || r.NativePlan.Model.DNS == nil {
			return conditions, err
		}
		return s.pinPolicyDNSGroups(ctx, request, r.NativePlan.Model.DNS.DomainGroups(), conditions)
	}
	if header.SchemaVersion != compiler.OpenWrtRoutedReleaseSchema {
		return nil, nil
	}
	routed, err := compiler.VerifyOpenWrtRoutedRelease(artifact, tenant, planHash)
	if err != nil || expectedRevision == 0 {
		return nil, controller.ErrPlanConflict
	}
	_, conditions, err := s.pinOpenWrtRoutedBase(ctx, routed.NativePlan.Capability, resource, expectedRevision, generation)
	return conditions, err
}

func (s *Store) pinPolicyDNSGroups(ctx context.Context, request controller.AtomicCommit, groups []domain.DNSDomainGroup, conditions []clientv3.Cmp) ([]clientv3.Cmp, error) {
	for _, group := range groups {
		_, guard, err := s.authorizedDNSDomainGroup(ctx, request, group.Version)
		if err != nil {
			return nil, err
		}
		conditions = append(conditions, guard)
	}
	return conditions, nil
}

func (s *Store) authorizedDNSDomainGroup(ctx context.Context, request controller.AtomicCommit, ref domain.DNSGroupVersion) (domain.DNSDomainGroup, clientv3.Cmp, error) {
	var empty domain.DNSDomainGroup
	unavailable := controller.RejectCompilation(compiler.CompileDiagnostic{Code: "dns-domain-group-unavailable", Details: "the exact DNS domain group version must be readable"})
	scope := domain.DNSRuleSourceScope{TenantID: ref.TenantID, LibraryID: ref.LibraryID}
	authorize, err := authorizer.New(s)
	if err != nil {
		return empty, clientv3.Cmp{}, controller.ErrAuthorizationUnknown
	}
	if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, request, scope.ResourceID(), domain.AuthOperationIntentRead); err != nil {
		if errors.Is(err, controller.ErrForbidden) {
			return empty, clientv3.Cmp{}, unavailable
		}
		return empty, clientv3.Cmp{}, err
	}
	head, err := s.dnsGroupScope(scope, request.ActorID, request.AuthorizationFence)
	if err != nil {
		return empty, clientv3.Cmp{}, err
	}
	record, condition, err := s.readPinnedDNSDomainGroupVersion(ctx, head, scope, ref.GroupID, ref.Revision)
	if errors.Is(err, controller.ErrIntentNotFound) || err == nil && record.Group.Version != ref {
		return empty, clientv3.Cmp{}, unavailable
	}
	return record.Group, condition, err
}

func (s *Store) pinOpenWrtRoutedBase(ctx context.Context, c compiler.OpenWrtRoutedCapability, resource string, expectedRevision, generation uint64,
) (domain.SignedOpenWrtBlockInstallation, []clientv3.Cmp, error) {
	var empty domain.SignedOpenWrtBlockInstallation
	scope := domain.NodeRecoveryScope{TenantID: c.OwnerTenant, NodeID: c.NodeID, NamespaceID: c.NamespaceID}
	_, watermark := openWrtBlockReceiptKeys(s.root, scope, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(watermark)).Commit()
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, 1)
	var proof domain.SignedOpenWrtBlockInstallation
	if err != nil || !durableAuthRecord(rows[0], maxRoutedReceipt) || digestBytes(rows[0].Value) != c.PreviousReceiptDigest ||
		decode(rows[0].Value, &proof) != nil || !validOpenWrtBlockReceipt(proof, s.writer.head, scope) {
		return empty, nil, controller.ErrPlanConflict
	}
	install := proof.Installation
	permit := install.Permit
	if permit.ReleaseResourceID != resource || permit.TargetRevision != expectedRevision || permit.InputGeneration >= generation ||
		permit.LeaseID != c.Preparation.Program.Lease.LeaseID || install.DefinitionsDigest != c.Preparation.Expected.DefinitionsDigest {
		return empty, nil, controller.ErrPlanConflict
	}
	history, _ := openWrtBlockReceiptKeys(s.root, scope, permit.OperationID)
	conditions := []clientv3.Cmp{recordCondition(watermark, rows[0])}
	reply, err = s.txn(ctx).If(conditions...).Then(clientv3.OpGet(history)).Commit()
	if err != nil || !reply.Succeeded {
		return empty, nil, controller.ErrPlanConflict
	}
	historyRows, err := transactionReads(reply.Responses, 1)
	if err != nil || !sameDurableAssignment(rows[0], historyRows[0]) {
		return empty, nil, controller.ErrPlanConflict
	}
	return proof, append(conditions, recordCondition(history, historyRows[0])), nil
}
