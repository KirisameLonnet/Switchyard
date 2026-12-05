package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/domain"
)

const recoveryGrantStageVersion = "switchyard.recovery-grant-stage.v1"
const recoveryGrantBatchSize = 24

type RecoveryGrantStageResult struct {
	Version           string `json:"schemaVersion"`
	ReservationDigest string `json:"reservationSha256"`
	ManifestDigest    string `json:"manifestSha256"`
	NextEpoch         string `json:"nextEpoch"`
	IntentDigest      string `json:"stagedIntentSha256"`
	Tenants           int    `json:"tenantCount"`
}

type grantMigrationValue struct {
	before, after []byte
	entry         *mvccpb.KeyValue
	staged        bool
}

type grantFenceMigration struct {
	epoch, fence grantMigrationValue
}

// CheckRestoredGrantFences allows the original sealed intent or only the
// expected staged pairs, while checking every other key against the seal.
func (p *PendingGrantRecovery) CheckRestoredGrantFences(ctx context.Context, restored *clientv3.Client) error {
	_, _, err := p.readRestoredGrantFences(ctx, restored, "")
	return err
}

// StageIntentGrantFences advances complete tenant pairs in bounded local
// transactions. The independent authority and its mirror stay sealed.
func (p *PendingGrantRecovery) StageIntentGrantFences(ctx context.Context, restored *clientv3.Client, verifyLedger func(context.Context) error) (RecoveryGrantStageResult, error) {
	empty := RecoveryGrantStageResult{}
	if verifyLedger == nil {
		return empty, grantadmin.ErrRecoveryGrants
	}
	scan, pending, err := p.readRestoredGrantFences(ctx, restored, "")
	if err != nil {
		return empty, err
	}
	if err := verifyLedger(ctx); err != nil {
		return empty, err
	}
	for start := 0; start < len(pending); start += recoveryGrantBatchSize {
		end := min(start+recoveryGrantBatchSize, len(pending))
		if err := p.stageGrantBatch(ctx, restored, scan, pending[start:end]); err != nil {
			return empty, err
		}
	}
	if len(pending) != 0 {
		scan, pending, err = p.readRestoredGrantFences(ctx, restored, "")
		if err != nil || len(pending) != 0 {
			return empty, grantadmin.ErrRecoveryGrants
		}
	}
	if err := verifyLedger(ctx); err != nil {
		return empty, err
	}
	result, raw, err := p.grantStageResult(scan)
	if err != nil || p.maintenance.putRecoveryEvidence(ctx, p.conditions, p.grantStageKey(), string(raw), 4<<10) != nil {
		return empty, grantadmin.ErrRecoveryGrants
	}
	return result, nil
}

func (p *PendingGrantRecovery) grantStageKey() string {
	return p.maintenance.successorKey() + "/authorization-staged"
}

func (p *PendingGrantRecovery) grantStageResult(scan checkpointScan) (RecoveryGrantStageResult, []byte, error) {
	manifest, err := json.Marshal(p.Grants)
	if err != nil {
		return RecoveryGrantStageResult{}, nil, grantadmin.ErrRecoveryGrants
	}
	result := RecoveryGrantStageResult{Version: recoveryGrantStageVersion, ReservationDigest: p.Grants.ReservationDigest,
		ManifestDigest: digestBytes(manifest), NextEpoch: p.Grants.NextEpoch, IntentDigest: scan.actualDigest, Tenants: len(p.Grants.Tenants)}
	raw, err := json.Marshal(result)
	return result, raw, err
}

func (p *PendingGrantRecovery) requireGrantStage(ctx context.Context, restored *clientv3.Client, preparedMirror string) (RecoveryGrantStageResult, []clientv3.Cmp, error) {
	empty := RecoveryGrantStageResult{}
	scan, pending, err := p.readRestoredGrantFences(ctx, restored, preparedMirror)
	if errors.Is(err, ErrCheckpointRelease) {
		return empty, nil, err
	}
	if err == nil && scan.pfRetirements {
		return empty, nil, ErrNodeRecoveryMissing
	}
	if err != nil || len(pending) != 0 {
		return empty, nil, grantadmin.ErrRecoveryGrants
	}
	result, raw, err := p.grantStageResult(scan)
	if err != nil {
		return empty, nil, grantadmin.ErrRecoveryGrants
	}
	key := p.grantStageKey()
	entries, err := p.maintenance.readRecoveryEntries(ctx, p.conditions, clientv3.OpGet(key))
	if err != nil || !durableAuthRecord(entries[0], 4<<10) || !immutableKV(entries[0]) || !bytes.Equal(entries[0].Value, raw) {
		return empty, nil, grantadmin.ErrRecoveryGrants
	}
	conditions := append([]clientv3.Cmp{}, p.conditions...)
	return result, append(conditions, recordCondition(key, entries[0])), nil
}

func (p *PendingGrantRecovery) readRestoredGrantFences(ctx context.Context, restored *clientv3.Client, preparedMirror string) (checkpointScan, []grantFenceMigration, error) {
	empty := checkpointScan{}
	if restored == nil {
		return empty, nil, grantadmin.ErrRecoveryGrants
	}
	if err := p.Check(ctx); err != nil {
		return empty, nil, err
	}
	root := p.Reservation.NextHead.IntentRoot
	checkpoint, err := p.maintenance.RequireIntentCheckpoint(ctx, root)
	if err != nil {
		return empty, nil, err
	}
	migrations := make([]grantFenceMigration, len(p.Grants.Tenants))
	keys := make(map[string]*grantMigrationValue, 2*len(migrations))
	for i, entry := range p.Grants.Tenants {
		before, after := entry.PreviousFence, entry.PreviousFence
		after.AuthorityEpoch, after.Generation, after.Operation = p.Grants.NextEpoch, entry.NextGeneration, domain.AuthFenceOperation{}
		oldFence, oldErr := json.Marshal(before)
		newFence, newErr := json.Marshal(after)
		if oldErr != nil || newErr != nil {
			return empty, nil, grantadmin.ErrRecoveryGrants
		}
		prefix := root + "/tenants/" + component(before.TenantID) + "/auth/"
		tenant := &migrations[i]
		tenant.epoch.before, tenant.epoch.after = []byte(before.AuthorityEpoch), []byte(after.AuthorityEpoch)
		tenant.fence.before, tenant.fence.after = oldFence, newFence
		keys[prefix+"epoch"], keys[prefix+"fence"] = &tenant.epoch, &tenant.fence
	}
	previousMirror := "maintenance:" + p.Reservation.PreviousHeadDigest
	retired := false
	old := p.maintenance.head
	authority := domain.IdentityAuthority{ID: old.AuthorityID, Epoch: old.Epoch, Generation: old.Generation}
	scan, err := p.maintenance.scanReleaseCheckpoint(ctx, restored, root, p.Reservation.NextHead.IntentClusterID, nil,
		func(kv *mvccpb.KeyValue) ([]byte, []byte, error) {
			if strings.HasSuffix(string(kv.Key), pfScopeRetirementSuffix) {
				if _, err := readPFScopeRetirementMarker(kv, root, authority); err != nil {
					return nil, nil, err
				}
				retired = true
			}
			if preparedMirror != "" && string(kv.Key) == writerHeadKey(root) && string(kv.Value) == preparedMirror {
				original := []byte(previousMirror)
				return original, original, nil
			}
			migration := keys[string(kv.Key)]
			if migration == nil {
				return kv.Value, kv.Value, nil
			}
			migration.entry = kv
			switch {
			case bytes.Equal(kv.Value, migration.before):
				return migration.before, kv.Value, nil
			case bytes.Equal(kv.Value, migration.after):
				migration.staged = true
				return migration.before, kv.Value, nil
			default:
				return nil, nil, grantadmin.ErrRecoveryGrants
			}
		})
	if err != nil {
		return empty, nil, err
	}
	if scan.mirror != previousMirror && (preparedMirror == "" || scan.mirror != preparedMirror) ||
		scan.digest != checkpoint.StateDigest || scan.records != checkpoint.Records {
		return empty, nil, ErrCheckpointMismatch
	}
	pending := make([]grantFenceMigration, 0, len(migrations))
	for _, tenant := range migrations {
		if tenant.epoch.entry == nil || tenant.fence.entry == nil || tenant.epoch.staged != tenant.fence.staged {
			return empty, nil, grantadmin.ErrRecoveryGrants
		}
		if !tenant.fence.staged {
			pending = append(pending, tenant)
		}
	}
	if err := p.Check(ctx); err != nil {
		return empty, nil, err
	}
	scan.pfRetirements = retired
	return scan, pending, nil
}

func (p *PendingGrantRecovery) stageGrantBatch(ctx context.Context, restored *clientv3.Client, scan checkpointScan, batch []grantFenceMigration) error {
	if err := p.Check(ctx); err != nil {
		return err
	}
	mirror := writerHeadKey(p.Reservation.NextHead.IntentRoot)
	compares := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(mirror), "=", scan.mirrorRev),
		clientv3.Compare(clientv3.Value(mirror), "=", scan.mirror), clientv3.Compare(clientv3.LeaseValue(mirror), "=", 0)}
	puts := make([]clientv3.Op, 0, 2*len(batch))
	for _, tenant := range batch {
		for _, record := range [2]grantMigrationValue{tenant.epoch, tenant.fence} {
			key := string(record.entry.Key)
			compares = append(compares, recordCondition(key, record.entry))
			puts = append(puts, clientv3.OpPut(key, string(record.after)))
		}
	}
	response, err := restored.Txn(ctx).If(compares...).Then(puts...).Commit()
	if err != nil || response == nil || response.Header == nil || response.Header.ClusterId != p.Reservation.NextHead.IntentClusterID || !response.Succeeded {
		return grantadmin.ErrRecoveryGrants
	}
	return nil
}
