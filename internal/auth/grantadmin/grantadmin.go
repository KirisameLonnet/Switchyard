// Package grantadmin coordinates durable authorization changes with the
// etcd fence that protects intent reads, commits and idempotent replays.
package grantadmin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const PolicyVersion = "exact-grants-v1"

var (
	ErrInvalid  = errors.New("invalid grant change")
	ErrConflict = errors.New("authorization change conflicts with current state")
	ErrUnknown  = errors.New("authorization change outcome is unknown")
)

type Change struct {
	OperationID      string               `json:"operationId"`
	TenantID         string               `json:"tenantId"`
	ExpectedRevision uint64               `json:"expectedRevision"`
	RequestDigest    string               `json:"requestDigest,omitempty"`
	Commit           []commitpolicy.Grant `json:"commitGrants"`
	Read             []policy.Grant       `json:"readGrants"`
}

type Plan struct {
	OperationID    string
	TenantID       string
	Epoch          string
	BaseGeneration uint64
	RequestDigest  string `json:",omitempty"`
	Before         domain.AuthSnapshot
	After          domain.AuthSnapshot
	Commit         commitpolicy.Snapshot
	Read           policy.Snapshot
}

type Prepared struct {
	Plan
	Preparation uint64
	Complete    bool
}

type Ledger interface {
	Prepare(context.Context, Change, string) (Prepared, error)
	Apply(context.Context, Prepared) (domain.AuthSnapshot, error)
	Complete(context.Context, Prepared) error
}

type Authority interface {
	ReadFence(context.Context, string) (domain.ObservedAuthFence, domain.TrustedAuthEpoch, error)
	SetInitialGrantFence(context.Context, Plan) error
	SetGrantFence(context.Context, domain.AuthFenceProposal, Plan) error
}

type Publisher struct {
	ledger    Ledger
	authority Authority
	epoch     string
}

func New(ledger Ledger, authority Authority, epoch string) (*Publisher, error) {
	if ledger == nil || authority == nil || !validID(epoch) {
		return nil, ErrInvalid
	}
	return &Publisher{ledger: ledger, authority: authority, epoch: epoch}, nil
}

func MakePlan(change Change, epoch string, generation uint64, before domain.AuthSnapshot) (Plan, error) {
	if !validID(change.TenantID) || !validID(change.OperationID) || !validID(epoch) ||
		change.ExpectedRevision != before.PGRevision || change.ExpectedRevision >= math.MaxInt64 ||
		generation >= math.MaxInt64 || (generation == 0) != (before == (domain.AuthSnapshot{})) ||
		(generation == 0) != (before.PGRevision == 0) || change.Commit == nil || change.Read == nil ||
		change.RequestDigest != "" && !validRequestDigest(change.RequestDigest) {
		return Plan{}, ErrInvalid
	}
	commit := commitpolicy.Snapshot{Schema: commitpolicy.SchemaForGrants(change.Commit), Tenant: change.TenantID, Version: PolicyVersion, Complete: true, Grants: change.Commit}
	read := policy.Snapshot{Tenant: change.TenantID, Version: PolicyVersion, Complete: true, Grants: change.Read}
	after, err := authorizer.DescribeSnapshot(before.PGRevision+1, commit, read)
	if err != nil {
		return Plan{}, ErrInvalid
	}
	return Plan{OperationID: change.OperationID, TenantID: change.TenantID, Epoch: epoch, BaseGeneration: generation,
		Before: before, After: after, Commit: commit, Read: read, RequestDigest: change.RequestDigest}, nil
}

func (p Prepared) ChangeOperation() domain.AuthFenceOperation {
	data, _ := json.Marshal(struct {
		Tenant, Epoch, Operation string
		Before, After            domain.AuthSnapshot
		RequestDigest            string `json:",omitempty"`
	}{p.TenantID, p.Epoch, p.OperationID, p.Before, p.After, p.RequestDigest})
	sum := sha256.Sum256(data)
	return domain.AuthFenceOperation{ID: p.OperationID, ChangeDigest: hex.EncodeToString(sum[:]), BaseGeneration: p.BaseGeneration,
		BaseSnapshot: p.Before, PreparationRevision: p.Preparation}
}

func (p Prepared) Validate() error {
	if p.Preparation == 0 {
		return ErrUnknown
	}
	return p.Plan.Validate()
}

func (p Plan) Validate() error {
	plan, err := MakePlan(Change{OperationID: p.OperationID, TenantID: p.TenantID, ExpectedRevision: p.Before.PGRevision,
		Commit: p.Commit.Grants, Read: p.Read.Grants, RequestDigest: p.RequestDigest}, p.Epoch, p.BaseGeneration, p.Before)
	if err != nil || plan.After != p.After || p.Commit.Tenant != p.TenantID || p.Read.Tenant != p.TenantID ||
		p.Commit.Schema != commitpolicy.SchemaForGrants(p.Commit.Grants) || p.Commit.Version != PolicyVersion || p.Read.Version != PolicyVersion ||
		!p.Commit.Complete || !p.Read.Complete {
		return ErrUnknown
	}
	return nil
}

func (p Prepared) Matches(change Change, epoch string) bool {
	plan, err := MakePlan(change, epoch, p.BaseGeneration, p.Before)
	return err == nil && p.TenantID == plan.TenantID && p.Epoch == plan.Epoch && p.OperationID == plan.OperationID &&
		p.RequestDigest == plan.RequestDigest && p.After == plan.After
}

func (p *Publisher) Publish(ctx context.Context, change Change) (domain.AuthSnapshot, error) {
	var empty domain.AuthSnapshot
	if p == nil || ctx == nil || !validID(change.TenantID) || !validID(change.OperationID) {
		return empty, ErrInvalid
	}
	prepared, err := p.ledger.Prepare(ctx, change, p.epoch)
	if err != nil {
		return empty, err
	}
	if prepared.Validate() != nil || !prepared.Matches(change, p.epoch) {
		return empty, ErrUnknown
	}
	if prepared.Complete {
		return prepared.After, nil
	}
	if prepared.Before.PGRevision > 0 {
		if err := p.closeFence(ctx, prepared); err != nil {
			return empty, err
		}
	}
	snapshot, err := p.ledger.Apply(ctx, prepared)
	if err != nil || snapshot != prepared.After {
		return empty, ErrUnknown
	}
	if prepared.Before.PGRevision == 0 {
		err = p.authority.SetInitialGrantFence(ctx, prepared.Plan)
	} else {
		err = p.activateFence(ctx, prepared, snapshot)
	}
	if err != nil {
		return empty, err
	}
	if err := p.ledger.Complete(ctx, prepared); err != nil {
		return empty, ErrUnknown
	}
	return snapshot, nil
}

func (p *Publisher) closeFence(ctx context.Context, change Prepared) error {
	fence, epoch, err := p.authority.ReadFence(ctx, change.TenantID)
	if err != nil {
		return ErrUnknown
	}
	request := domain.AuthPreparedChange{TenantID: change.TenantID, AuthorityEpoch: change.Epoch, Operation: change.ChangeOperation(), Verified: true}
	proposal, err := controller.BeginAuthChange(fence, epoch, request)
	if errors.Is(err, controller.ErrFenceConflict) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnknown
	}
	if proposal.Next != nil {
		return p.authority.SetGrantFence(ctx, proposal, change.Plan)
	}
	return nil
}

func (p *Publisher) activateFence(ctx context.Context, change Prepared, snapshot domain.AuthSnapshot) error {
	fence, epoch, err := p.authority.ReadFence(ctx, change.TenantID)
	if err != nil {
		return ErrUnknown
	}
	evidence := domain.AuthAppliedEvidence{TenantID: change.TenantID, AuthorityEpoch: change.Epoch, Generation: change.BaseGeneration + 1,
		Operation: change.ChangeOperation(), Snapshot: snapshot, Verified: true}
	proposal, err := controller.RecordAuthApplied(fence, epoch, evidence)
	if err != nil {
		return ErrUnknown
	}
	if proposal.Next != nil {
		if err := p.authority.SetGrantFence(ctx, proposal, change.Plan); err != nil {
			return err
		}
		fence, epoch, err = p.authority.ReadFence(ctx, change.TenantID)
		if err != nil {
			return ErrUnknown
		}
	}
	proposal, err = controller.ActivateAuthFence(fence, epoch, evidence)
	if err != nil {
		return ErrUnknown
	}
	if proposal.Next == nil {
		return nil
	}
	return p.authority.SetGrantFence(ctx, proposal, change.Plan)
}

func validID(value string) bool {
	if len(value) < 1 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', char == '-', char == '_', char == '.':
		default:
			return false
		}
	}
	return true
}

func validRequestDigest(value string) bool {
	if len(value) != 2*sha256.Size || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
