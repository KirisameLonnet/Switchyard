package grantadmin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type PolicyPackageGrantLedger interface {
	ReadPreparedGrantChange(context.Context, string, string) (Prepared, bool, error)
}

// PolicyPackageGrants provisions resource-local grants through the same
// durable authorization publisher used by member management.
type PolicyPackageGrants struct {
	ledger    PolicyPackageGrantLedger
	facts     authorizer.Facts
	authorize MemberAuthorizer
	publisher *Publisher
}

func NewPolicyPackageGrants(ledger PolicyPackageGrantLedger, facts authorizer.Facts, authorize MemberAuthorizer, publisher *Publisher) (*PolicyPackageGrants, error) {
	if ledger == nil || facts == nil || authorize == nil || publisher == nil {
		return nil, ErrInvalid
	}
	return &PolicyPackageGrants{ledger: ledger, facts: facts, authorize: authorize, publisher: publisher}, nil
}

// Resume finds only the exact durable create operation for this authenticated
// actor. The caller must still authorize a normal resource read before
// exposing any saved configuration, including after operation replay.
func (g *PolicyPackageGrants) Resume(ctx context.Context, actor string, request domain.PolicyPackageCreate) (bool, error) {
	if !validMemberIdentifier(actor) || !request.Valid() {
		return false, ErrInvalid
	}
	return g.resumeResource(ctx, actor, request.TenantID, domain.PolicyPackageID(request.TenantID, actor, request.OperationID), request.RequestDigest(actor), domain.ErrPolicyPackageOperation)
}

func (g *PolicyPackageGrants) resumeResource(ctx context.Context, actor, tenant, operation, digest string, operationConflict error) (bool, error) {
	prepared, exists, err := g.ledger.ReadPreparedGrantChange(ctx, tenant, operation)
	if err != nil || !exists {
		return exists, err
	}
	if prepared.Validate() != nil || prepared.Epoch != g.publisher.epoch || prepared.TenantID != tenant || prepared.OperationID != operation {
		return true, ErrUnknown
	}
	if prepared.RequestDigest != digest {
		return true, operationConflict
	}
	if prepared.Complete {
		return true, nil
	}

	authorized, err := g.authorize.AuthorizeTenantManage(ctx, actor, tenant)
	if err != nil {
		fence, epoch, readErr := g.facts.ReadFence(ctx, tenant)
		if readErr != nil || epoch.TenantID != tenant || epoch.Epoch != prepared.Epoch || fence.Fence.Operation != prepared.ChangeOperation() {
			return true, err
		}
		switch fence.Fence.Phase {
		case domain.AuthFenceTransition, domain.AuthFenceAppliedVerified:
			if !errors.Is(err, controller.ErrAuthorizationUnknown) {
				return true, err
			}
		case domain.AuthFenceActive:
			if fence.Fence.Snapshot != prepared.After {
				return true, err
			}
		default:
			return true, err
		}
	} else if authorized.Epoch.Epoch != prepared.Epoch || authorized.Fence.Fence.Snapshot != prepared.Before && authorized.Fence.Fence.Snapshot != prepared.After {
		return true, ErrConflict
	}
	_, err = g.publisher.Publish(ctx, Change{OperationID: operation, TenantID: tenant, ExpectedRevision: prepared.Before.PGRevision,
		RequestDigest: digest, Commit: prepared.Commit.Grants, Read: prepared.Read.Grants})
	return true, err
}

// Publish is called only after the exact tenant-authorized etcd reservation
// exists. The verified tenant scope permits creation, and the resulting
// grants let that actor operate only the newly allocated resource.
func (g *PolicyPackageGrants) Publish(ctx context.Context, actor string, request domain.PolicyPackageCreate, auth controller.CommitAuthorization) error {
	if !validMemberIdentifier(actor) || !request.Valid() {
		return ErrInvalid
	}
	return g.publishResource(ctx, actor, request.TenantID, domain.PolicyPackageID(request.TenantID, actor, request.OperationID), request.RequestDigest(actor), domain.ErrPolicyPackageOperation, auth)
}

func (g *PolicyPackageGrants) publishResource(ctx context.Context, actor, tenant, resource, digest string, operationConflict error, auth controller.CommitAuthorization) error {
	return g.publishResourceOperation(ctx, actor, tenant, resource, resource, digest, operationConflict, auth)
}

// GrantDevicePolicyRole follows proof of an existing recorded role and an
// explicit tenant-administration grant. It changes only that exact role.
func (g *PolicyPackageGrants) GrantDevicePolicyRole(ctx context.Context, actor string, subject domain.RoleBindingSubject, auth controller.CommitAuthorization) error {
	if !validMemberIdentifier(actor) || !subject.Valid() {
		return ErrInvalid
	}
	resource := domain.RoleBindingResourceID(subject)
	raw, _ := json.Marshal([3]string{subject.TenantID, actor, resource})
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	return g.publishResourceOperation(ctx, actor, subject.TenantID, resource, "device-role-access-"+digest, digest, ErrConflict, auth)
}

// GrantEnrolledDevicePolicyTarget is called after a tenant manager selects a
// connected, enrolled node. It grants only that node's deployment resource.
func (g *PolicyPackageGrants) GrantEnrolledDevicePolicyTarget(ctx context.Context, actor string, scope domain.NodeRecoveryScope,
	auth controller.CommitAuthorization,
) error {
	resource := domain.EnrolledPolicyTargetResourceID(scope)
	if !validMemberIdentifier(actor) || resource == "" {
		return ErrInvalid
	}
	raw, _ := json.Marshal([3]string{scope.TenantID, actor, resource})
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	return g.publishResourceOperation(ctx, actor, scope.TenantID, resource, "device-target-access-"+digest, digest, ErrConflict, auth,
		domain.AuthOperationInventoryEgressList)
}

// GrantNewNodeInventory authorizes a manager to complete setup on only the
// node allocated by their exact enrollment operation.
func (g *PolicyPackageGrants) GrantNewNodeInventory(ctx context.Context, actor string, spec domain.NodeEnrollmentSpec,
	auth controller.CommitAuthorization,
) error {
	if !validMemberIdentifier(actor) || !spec.Valid() {
		return ErrInvalid
	}
	node := "node-" + domain.NodeEnrollmentID(spec.TenantID, actor, spec.OperationID)
	raw, _ := json.Marshal([3]string{spec.TenantID, actor, node})
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	return g.publishScopedOperations(ctx, actor, spec.TenantID, node, "node-enrollment-access-"+digest, digest, ErrConflict, auth,
		[]string{domain.AuthOperationInventoryConfirm, domain.AuthOperationInventoryRegisterClient, domain.AuthOperationInventoryRenameSubject},
		[]string{domain.AuthOperationInventoryInterfaceList, domain.AuthOperationInventoryClientList, domain.AuthOperationInventorySubjectList,
			domain.AuthOperationInventoryObservationRead, domain.AuthOperationAuditList, domain.AuthOperationAuditGet})
}

func (g *PolicyPackageGrants) publishResourceOperation(ctx context.Context, actor, tenant, resource, operationID, digest string, operationConflict error, auth controller.CommitAuthorization, extraReads ...string) error {
	defaultReads := []string{domain.AuthOperationIntentRead, domain.AuthOperationWorkRead, domain.AuthOperationWorkList, domain.AuthOperationAuditList, domain.AuthOperationAuditGet}
	return g.publishScopedOperations(ctx, actor, tenant, resource, operationID, digest, operationConflict, auth,
		[]string{controller.CommitIntentOperation}, append(defaultReads, extraReads...))
}

func (g *PolicyPackageGrants) publishScopedOperations(ctx context.Context, actor, tenant, resource, operationID, digest string,
	operationConflict error, auth controller.CommitAuthorization, writes, readOperations []string,
) error {
	exists, err := g.resumeResource(ctx, actor, tenant, operationID, digest, operationConflict)
	if err != nil || exists {
		return err
	}
	pins, err := controller.AuthorizeFenceUse(auth.Fence, auth.Epoch, domain.AuthUseRequest{
		TenantID: tenant, ActorID: actor, ResourceID: tenant, Operation: domain.AuthOperationTenantManage,
	}, auth.Decision)
	if err != nil || pins.AuthorityEpoch != g.publisher.epoch {
		return ErrUnknown
	}
	commit, read, err := g.facts.ReadSnapshot(ctx, pins)
	if err != nil || commit.Tenant != tenant || read.Tenant != tenant {
		return ErrUnknown
	}
	revision := auth.Fence.Fence.Snapshot.PGRevision
	known, err := authorizer.DescribeSnapshot(revision, commit, read)
	if err != nil || known != auth.Fence.Fence.Snapshot {
		return ErrUnknown
	}
	mutations := slices.Clone(commit.Grants)
	for _, operation := range writes {
		grant := commitpolicy.Grant{Actor: actor, Resource: resource, Operation: operation}
		if !slices.Contains(mutations, grant) {
			mutations = append(mutations, grant)
		}
	}
	reads := slices.Clone(read.Grants)
	for _, operation := range readOperations {
		grant := policy.Grant{Actor: actor, Resource: resource, Operation: operation}
		if !slices.Contains(reads, grant) {
			reads = append(reads, grant)
		}
	}
	_, err = g.publisher.Publish(ctx, Change{OperationID: operationID, TenantID: tenant, ExpectedRevision: revision,
		RequestDigest: digest, Commit: mutations, Read: reads})
	return err
}
