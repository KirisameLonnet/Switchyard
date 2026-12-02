package grantadmin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const (
	MemberAccountActive   = "active"
	MemberAccountDisabled = "disabled"
	MemberAccountPending  = "pending"
	MemberAccountUnknown  = "unknown"
)

var (
	ErrMemberNotFound    = errors.New("tenant member account not found")
	ErrLastAdministrator = errors.New("tenant requires an active administrator")
	ErrNoMemberChange    = errors.New("member permissions did not change")
)

type MemberAccount struct {
	ActorID  string
	Username string
	State    string
}

type MemberGrant struct {
	ResourceID string
	Operation  string
}

type Member struct {
	MemberAccount
	Grants []MemberGrant
}

type MemberList struct {
	Revision uint64
	Members  []Member
}

type MemberChange struct {
	TenantID         string
	ExpectedRevision uint64
	ActorID          string
	Username         string
	Grants           []MemberGrant
}

type MemberPreview struct {
	PlanDigest string
	Before     Member
	After      Member
}

type MemberDirectory interface {
	ReadPreparedGrantChange(context.Context, string, string) (Prepared, bool, error)
	GetLocalMemberAccount(ctx context.Context, namespace, username string) (MemberAccount, error)
	ReadLocalMemberAccounts(ctx context.Context, namespace string, actors []string) (map[string]MemberAccount, error)
}

type MemberAuthorizer interface {
	AuthorizeTenantManage(ctx context.Context, actorID, tenantID string) (controller.CommitAuthorization, error)
}

type MemberManager struct {
	directory MemberDirectory
	facts     authorizer.Facts
	authorize MemberAuthorizer
	publisher *Publisher
	namespace string
}

func NewMemberManager(directory MemberDirectory, facts authorizer.Facts, authorize MemberAuthorizer, publisher *Publisher, namespace string) (*MemberManager, error) {
	if directory == nil || facts == nil || authorize == nil || publisher == nil || namespace == "" {
		return nil, ErrInvalid
	}
	return &MemberManager{directory: directory, facts: facts, authorize: authorize, publisher: publisher, namespace: namespace}, nil
}

type authorizedMembers struct {
	fence  domain.ObservedAuthFence
	epoch  domain.TrustedAuthEpoch
	commit commitpolicy.Snapshot
	read   policy.Snapshot
}

func (m *MemberManager) authorizeUse(ctx context.Context, actor, tenant string) (controller.CommitAuthorization, domain.AuthFencePreconditions, error) {
	auth, err := m.authorize.AuthorizeTenantManage(ctx, actor, tenant)
	if err != nil {
		return controller.CommitAuthorization{}, domain.AuthFencePreconditions{}, err
	}
	pins, err := controller.AuthorizeFenceUse(auth.Fence, auth.Epoch, domain.AuthUseRequest{
		TenantID: tenant, ActorID: actor, ResourceID: tenant, Operation: domain.AuthOperationTenantManage,
	}, auth.Decision)
	if err != nil || pins.AuthorityEpoch != m.publisher.epoch {
		return controller.CommitAuthorization{}, domain.AuthFencePreconditions{}, ErrUnknown
	}
	return auth, pins, nil
}

func (m *MemberManager) load(ctx context.Context, actor, tenant string) (authorizedMembers, error) {
	if !validMemberIdentifier(actor) || !validID(tenant) {
		return authorizedMembers{}, ErrInvalid
	}
	auth, pins, err := m.authorizeUse(ctx, actor, tenant)
	if err != nil {
		return authorizedMembers{}, err
	}
	commit, read, err := m.facts.ReadSnapshot(ctx, pins)
	if err != nil || commit.Tenant != tenant || read.Tenant != tenant {
		return authorizedMembers{}, ErrUnknown
	}
	descriptor, err := authorizer.DescribeSnapshot(auth.Fence.Fence.Snapshot.PGRevision, commit, read)
	if err != nil || descriptor != auth.Fence.Fence.Snapshot {
		return authorizedMembers{}, ErrUnknown
	}
	return authorizedMembers{fence: auth.Fence, epoch: auth.Epoch, commit: commit, read: read}, nil
}

func (m *MemberManager) checkCurrent(ctx context.Context, tenant string, expected domain.ObservedAuthFence, expectedEpoch domain.TrustedAuthEpoch) error {
	fence, epoch, err := m.facts.ReadFence(ctx, tenant)
	if err != nil {
		return ErrUnknown
	}
	if fence != expected || epoch != expectedEpoch {
		return ErrConflict
	}
	return nil
}

func (m *MemberManager) List(ctx context.Context, actor, tenant string) (MemberList, error) {
	state, err := m.load(ctx, actor, tenant)
	if err != nil {
		return MemberList{}, err
	}
	grants := memberGrants(state)
	actors := make([]string, 0, len(grants))
	for id := range grants {
		actors = append(actors, id)
	}
	accounts, err := m.directory.ReadLocalMemberAccounts(ctx, m.namespace, actors)
	if err != nil {
		return MemberList{}, err
	}
	members := make([]Member, 0, len(actors))
	for _, id := range actors {
		members = append(members, memberWithGrants(id, accounts[id], grants[id]))
	}
	slices.SortFunc(members, func(a, b Member) int {
		if a.Username != b.Username {
			return strings.Compare(a.Username, b.Username)
		}
		return strings.Compare(a.ActorID, b.ActorID)
	})
	if err := m.checkCurrent(ctx, tenant, state.fence, state.epoch); err != nil {
		return MemberList{}, err
	}
	return MemberList{Revision: state.fence.Fence.Snapshot.PGRevision, Members: members}, nil
}

func (m *MemberManager) Preview(ctx context.Context, actor string, input MemberChange) (MemberPreview, error) {
	change, err := canonicalMemberChange(input)
	if err != nil {
		return MemberPreview{}, err
	}
	preview, _, err := m.prepare(ctx, actor, change, "preview", "")
	return preview, err
}

func (m *MemberManager) Submit(ctx context.Context, actor, operationID, planDigest string, input MemberChange) (uint64, error) {
	change, err := canonicalMemberChange(input)
	if err != nil || !validMemberIdentifier(actor) || !validID(operationID) || !validRequestDigest(planDigest) {
		return 0, ErrInvalid
	}
	ledgerID := "member-" + memberDigest("operation", []string{actor, operationID})
	digest := memberDigest("request", struct {
		Actor, Plan string
		Change      MemberChange
	}{actor, planDigest, change})
	prepared, exists, err := m.directory.ReadPreparedGrantChange(ctx, change.TenantID, ledgerID)
	if err != nil {
		return 0, err
	}
	if exists {
		return m.replay(ctx, actor, change.TenantID, ledgerID, digest, prepared)
	}
	preview, publication, err := m.prepare(ctx, actor, change, ledgerID, digest)
	if err != nil {
		return 0, err
	}
	if preview.PlanDigest != planDigest {
		return 0, ErrConflict
	}
	snapshot, err := m.publisher.Publish(ctx, publication)
	return snapshot.PGRevision, err
}

func (m *MemberManager) replay(ctx context.Context, actor, tenant, operation, digest string, prepared Prepared) (uint64, error) {
	if prepared.Validate() != nil || prepared.Epoch != m.publisher.epoch || prepared.TenantID != tenant || prepared.OperationID != operation {
		return 0, ErrUnknown
	}
	if prepared.RequestDigest != digest {
		return 0, ErrConflict
	}
	auth, _, canRead := m.authorizeUse(ctx, actor, tenant)
	if prepared.Complete {
		if canRead != nil {
			return 0, canRead
		}
		if err := m.checkCurrent(ctx, tenant, auth.Fence, auth.Epoch); err != nil {
			return 0, err
		}
		return prepared.After.PGRevision, nil
	}
	if canRead != nil {
		fence, epoch, err := m.facts.ReadFence(ctx, tenant)
		if err != nil || epoch.Epoch != prepared.Epoch || epoch.TenantID != tenant || fence.Fence.Operation != prepared.ChangeOperation() {
			return 0, canRead
		}
		// A suspended fence can only resume the already authorized, exact
		// change. An active fence may need only the final ledger write.
		switch fence.Fence.Phase {
		case domain.AuthFenceTransition, domain.AuthFenceAppliedVerified:
			if !errors.Is(canRead, controller.ErrAuthorizationUnknown) {
				return 0, canRead
			}
		case domain.AuthFenceActive:
			if fence.Fence.Snapshot != prepared.After {
				return 0, canRead
			}
		default:
			return 0, canRead
		}
	}
	snapshot, err := m.publisher.Publish(ctx, Change{OperationID: operation, TenantID: tenant, ExpectedRevision: prepared.Before.PGRevision,
		RequestDigest: digest, Commit: prepared.Commit.Grants, Read: prepared.Read.Grants})
	if err == nil && errors.Is(canRead, controller.ErrForbidden) {
		return 0, canRead
	}
	return snapshot.PGRevision, err
}

func (m *MemberManager) prepare(ctx context.Context, actor string, input MemberChange, operation, requestDigest string) (MemberPreview, Change, error) {
	state, err := m.load(ctx, actor, input.TenantID)
	if err != nil {
		return MemberPreview{}, Change{}, err
	}
	if state.fence.Fence.Snapshot.PGRevision != input.ExpectedRevision {
		return MemberPreview{}, Change{}, ErrConflict
	}
	grants := memberGrants(state)
	target := input.ActorID
	var account MemberAccount
	if input.Username != "" {
		account, err = m.directory.GetLocalMemberAccount(ctx, m.namespace, input.Username)
		if err != nil {
			return MemberPreview{}, Change{}, err
		}
		if account.State != MemberAccountActive || !validMemberIdentifier(account.ActorID) {
			return MemberPreview{}, Change{}, ErrMemberNotFound
		}
		target = account.ActorID
	} else {
		if len(grants[target]) == 0 {
			return MemberPreview{}, Change{}, ErrMemberNotFound
		}
		accounts, err := m.directory.ReadLocalMemberAccounts(ctx, m.namespace, []string{target})
		if err != nil {
			return MemberPreview{}, Change{}, err
		}
		account = accounts[target]
	}
	before := memberWithGrants(target, account, grants[target])
	if slices.Equal(before.Grants, input.Grants) {
		return MemberPreview{}, Change{}, ErrNoMemberChange
	}
	publication := replaceMemberGrants(state, input, target, operation, requestDigest)
	plan, err := MakePlan(publication, state.epoch.Epoch, state.fence.Fence.Generation, state.fence.Fence.Snapshot)
	if err != nil {
		return MemberPreview{}, Change{}, err
	}
	if err := m.requireAdministrator(ctx, actor, input.TenantID, plan.Commit.Grants); err != nil {
		return MemberPreview{}, Change{}, err
	}
	if err := m.checkCurrent(ctx, input.TenantID, state.fence, state.epoch); err != nil {
		return MemberPreview{}, Change{}, err
	}
	digest := memberDigest("preview", struct {
		Actor, Tenant, Epoch, Target string
		Generation                   uint64
		Before, After                domain.AuthSnapshot
	}{actor, input.TenantID, state.epoch.Epoch, target, state.fence.Fence.Generation, plan.Before, plan.After})
	return MemberPreview{PlanDigest: digest, Before: before, After: memberWithGrants(target, account, input.Grants)}, publication, nil
}

func (m *MemberManager) requireAdministrator(ctx context.Context, actor, tenant string, grants []commitpolicy.Grant) error {
	var admins []string
	for _, grant := range grants {
		if grant.Resource != tenant || grant.Operation != domain.AuthOperationTenantManage {
			continue
		}
		if grant.Actor == actor {
			return nil // The authenticated browser account remains a tenant administrator.
		}
		admins = append(admins, grant.Actor)
	}
	accounts, err := m.directory.ReadLocalMemberAccounts(ctx, m.namespace, admins)
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if account.State == MemberAccountActive {
			return nil
		}
	}
	return ErrLastAdministrator
}

func replaceMemberGrants(state authorizedMembers, input MemberChange, target, operation, digest string) Change {
	replacement := Change{OperationID: operation, TenantID: input.TenantID, ExpectedRevision: input.ExpectedRevision, RequestDigest: digest,
		Commit: make([]commitpolicy.Grant, 0, len(state.commit.Grants)), Read: make([]policy.Grant, 0, len(state.read.Grants))}
	for _, grant := range state.commit.Grants {
		if grant.Actor != target {
			replacement.Commit = append(replacement.Commit, grant)
		}
	}
	for _, grant := range state.read.Grants {
		if grant.Actor != target {
			replacement.Read = append(replacement.Read, grant)
		}
	}
	for _, grant := range input.Grants {
		if commitpolicy.SupportsOperation(grant.Operation) {
			replacement.Commit = append(replacement.Commit, commitpolicy.Grant{Actor: target, Resource: grant.ResourceID, Operation: grant.Operation})
		} else {
			replacement.Read = append(replacement.Read, policy.Grant{Actor: target, Resource: grant.ResourceID, Operation: grant.Operation})
		}
	}
	return replacement
}

func memberGrants(state authorizedMembers) map[string][]MemberGrant {
	grants := make(map[string][]MemberGrant)
	for _, grant := range state.commit.Grants {
		grants[grant.Actor] = append(grants[grant.Actor], MemberGrant{ResourceID: grant.Resource, Operation: grant.Operation})
	}
	for _, grant := range state.read.Grants {
		grants[grant.Actor] = append(grants[grant.Actor], MemberGrant{ResourceID: grant.Resource, Operation: grant.Operation})
	}
	for _, set := range grants {
		slices.SortFunc(set, compareMemberGrant)
	}
	return grants
}

func memberWithGrants(actor string, account MemberAccount, grants []MemberGrant) Member {
	if account.ActorID == "" {
		account = MemberAccount{ActorID: actor, State: MemberAccountUnknown}
	}
	return Member{MemberAccount: account, Grants: grants}
}

func canonicalMemberChange(change MemberChange) (MemberChange, error) {
	if !validID(change.TenantID) || change.ExpectedRevision == 0 || change.ExpectedRevision >= math.MaxInt64 ||
		(change.ActorID == "") == (change.Username == "") || !validMemberIdentifier(change.ActorID+change.Username) ||
		len(change.Grants) > commitpolicy.MaxGrants+policy.MaxGrants {
		return MemberChange{}, ErrInvalid
	}
	change.Grants = append([]MemberGrant{}, change.Grants...)
	slices.SortFunc(change.Grants, compareMemberGrant)
	for i, grant := range change.Grants {
		if !validMemberIdentifier(grant.ResourceID) || (!policy.SupportsOperation(grant.Operation) && !commitpolicy.SupportsOperation(grant.Operation)) ||
			(i > 0 && change.Grants[i-1] == grant) {
			return MemberChange{}, ErrInvalid
		}
		switch grant.Operation {
		case domain.AuthOperationTenantManage, domain.AuthOperationNodeEnrollment, domain.AuthOperationInventoryNodeList:
			if grant.ResourceID != change.TenantID {
				return MemberChange{}, ErrInvalid
			}
		}
	}
	return change, nil
}

func compareMemberGrant(a, b MemberGrant) int {
	if a.ResourceID != b.ResourceID {
		return strings.Compare(a.ResourceID, b.ResourceID)
	}
	return strings.Compare(a.Operation, b.Operation)
}

func validMemberIdentifier(value string) bool {
	return value != "" && len(value) <= 256 && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func memberDigest(kind string, data any) string {
	encoded, _ := json.Marshal(data)
	sum := sha256.Sum256(append([]byte("switchyard.tenant-member."+kind+".v1\x00"), encoded...))
	return hex.EncodeToString(sum[:])
}
