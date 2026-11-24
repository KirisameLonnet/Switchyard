package etcd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const recoveryGrantsVersion = "switchyard.recovery-grants.v1"
const recoveryGrantsMaxBytes = 256 << 10

type RecoveryGrantTenant struct {
	PreviousFence  domain.AuthFence `json:"previousFence"`
	NextGeneration uint64           `json:"nextGeneration"`
}

type RecoveryGrants struct {
	Version           string                `json:"schemaVersion"`
	ReservationDigest string                `json:"reservationSha256"`
	NextEpoch         string                `json:"nextEpoch"`
	Tenants           []RecoveryGrantTenant `json:"tenants"`
}

type recoveryGrantKeys struct {
	epoch, fence, commit, read *mvccpb.KeyValue
}

// PrepareSuccessorGrants authenticates the migration plan without writing to
// either restored cluster. The caller obtains tenants in the same PostgreSQL
// snapshot as the product digest in identity.
func (m *WriterMaintenance) PrepareSuccessorGrants(ctx context.Context, restored *clientv3.Client, identity domain.IdentitySnapshot, tenants []grantadmin.RecoveredTenant, recoveryID string, target RecoveryTarget) (RecoveryGrants, error) {
	empty := RecoveryGrants{}
	restoredGrants := make(map[string]*recoveryGrantKeys)
	prefix := target.IntentRoot + "/tenants/"
	verified, err := m.verifySuccessor(ctx, restored, identity, recoveryID, target, func(key *mvccpb.KeyValue) error {
		return collectRecoveryGrants(restoredGrants, prefix, key)
	})
	if err != nil {
		return empty, err
	}
	conditions, err := m.requireSuccessorReservation(ctx, verified)
	if err != nil {
		return empty, err
	}
	if len(restoredGrants) != len(tenants) {
		return empty, grantadmin.ErrRecoveryGrants
	}
	plan := RecoveryGrants{Version: recoveryGrantsVersion, ReservationDigest: digestBytes([]byte(verified.raw)), NextEpoch: target.Epoch,
		Tenants: make([]RecoveryGrantTenant, 0, len(tenants))}
	for i, tenant := range tenants {
		if i > 0 && tenants[i-1].TenantID >= tenant.TenantID {
			return empty, grantadmin.ErrRecoveryGrants
		}
		entry, err := verifyRecoveredTenant(restoredGrants[tenant.TenantID], tenant, m.head.Epoch)
		if err != nil {
			return empty, err
		}
		plan.Tenants = append(plan.Tenants, entry)
	}
	raw, err := json.Marshal(plan)
	if err != nil || len(raw) > recoveryGrantsMaxBytes {
		return empty, grantadmin.ErrRecoveryGrants
	}
	key, _ := m.successorKeys(verified)
	if err := m.putRecoveryEvidence(ctx, conditions, key+"/authorization", string(raw), recoveryGrantsMaxBytes); err != nil {
		return empty, grantadmin.ErrRecoveryGrants
	}
	return plan, nil
}

func collectRecoveryGrants(grants map[string]*recoveryGrantKeys, prefix string, entry *mvccpb.KeyValue) error {
	path, tenantKey := strings.CutPrefix(string(entry.Key), prefix)
	if !tenantKey {
		return nil
	}
	segment, suffix, found := strings.Cut(path, "/")
	tenant, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil || !found || len(tenant) == 0 || len(tenant) > 128 || component(string(tenant)) != segment {
		return grantadmin.ErrRecoveryGrants
	}
	keys := grants[string(tenant)]
	if keys == nil {
		if len(grants) == grantadmin.MaxRecoveryTenants {
			return grantadmin.ErrRecoveryGrants
		}
		keys = &recoveryGrantKeys{}
		grants[string(tenant)] = keys
	}
	switch suffix {
	case "auth/epoch":
		keys.epoch = entry
	case "auth/fence":
		keys.fence = entry
	case "auth/snapshots/commit-intent":
		keys.commit = entry
	case "auth/snapshots/inventory-read":
		keys.read = entry
	default:
		if suffix == "auth" || strings.HasPrefix(suffix, "auth/") {
			return grantadmin.ErrRecoveryGrants
		}
	}
	return nil
}

func verifyRecoveredTenant(keys *recoveryGrantKeys, tenant grantadmin.RecoveredTenant, epoch string) (RecoveryGrantTenant, error) {
	empty := RecoveryGrantTenant{}
	var fence domain.AuthFence
	var commit commitpolicy.Snapshot
	var read policy.Snapshot
	if keys == nil || !durableAuthRecord(keys.epoch, 256) || !durableAuthRecord(keys.fence, 64<<10) ||
		!durableAuthRecord(keys.commit, 1<<20) || !durableAuthRecord(keys.read, 1<<20) ||
		string(keys.epoch.Value) != epoch || decode(keys.fence.Value, &fence) != nil ||
		decode(keys.commit.Value, &commit) != nil || decode(keys.read.Value, &read) != nil ||
		fence.TenantID != tenant.TenantID || commit.Tenant != tenant.TenantID || read.Tenant != tenant.TenantID ||
		fence.Generation != tenant.Generation || fence.Snapshot != tenant.Snapshot || tenant.Epoch != epoch ||
		tenant.Generation >= math.MaxInt64 || !tenant.Last.Complete || tenant.Last.Validate() != nil ||
		tenant.Last.TenantID != tenant.TenantID || tenant.Last.After != tenant.Snapshot {
		return empty, grantadmin.ErrRecoveryGrants
	}
	trusted := domain.TrustedAuthEpoch{TenantID: tenant.TenantID, Epoch: epoch, Revision: uint64(keys.epoch.ModRevision)}
	observed := domain.ObservedAuthFence{Fence: fence, Revision: uint64(keys.fence.ModRevision)}
	_, err := controller.CheckActiveAuthFence(observed, trusted)
	snapshot, describeErr := authorizer.DescribeSnapshot(tenant.Snapshot.PGRevision, commit, read)
	if err != nil || describeErr != nil || snapshot != tenant.Snapshot {
		return empty, grantadmin.ErrRecoveryGrants
	}
	operation := domain.AuthFenceOperation{}
	lastGeneration := tenant.Last.BaseGeneration + 1
	if tenant.Last.Epoch == epoch {
		if tenant.Generation != lastGeneration {
			return empty, grantadmin.ErrRecoveryGrants
		}
		if tenant.Last.BaseGeneration != 0 {
			operation = tenant.Last.ChangeOperation()
		}
	} else if tenant.Generation <= lastGeneration {
		return empty, grantadmin.ErrRecoveryGrants
	}
	if fence.Operation != operation {
		return empty, grantadmin.ErrRecoveryGrants
	}
	return RecoveryGrantTenant{PreviousFence: fence, NextGeneration: tenant.Generation + 1}, nil
}
