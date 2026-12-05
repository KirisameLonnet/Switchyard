package etcd

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// Read only the checkpoint's installed generation. No Store or live writer
// is constructed from the historical active-head view used by the decoders.
func (m *WriterMaintenance) routeRecoverySources(ctx context.Context, intent *clientv3.Client, checkpoint WriterCheckpoint) ([]domain.SignedRouteStageReceipt, error) {
	if intent == nil || len(m.head.RoutedSigners) == 0 || len(m.head.RoutedSigners) > maxRecoveryScopes {
		return nil, ErrNodeRecoveryMissing
	}
	assignments, activated := map[string]*mvccpb.KeyValue{}, map[string]*mvccpb.KeyValue{}
	retired := false
	authority := domain.IdentityAuthority{ID: m.head.AuthorityID, Epoch: m.head.Epoch, Generation: m.head.Generation}
	scan, err := scanCheckpointEntries(ctx, intent, checkpoint.IntentRoot, checkpoint.IntentID, func(kv *mvccpb.KeyValue) error {
		key := string(kv.Key)
		var target map[string]*mvccpb.KeyValue
		switch {
		case strings.HasSuffix(key, "/route-stages/assignment"):
			target = assignments
		case strings.HasSuffix(key, "/route-stages/activated"):
			target = activated
		case strings.HasSuffix(key, pfScopeRetirementSuffix):
			if _, err := readPFScopeRetirementMarker(kv, checkpoint.IntentRoot, authority); err != nil {
				return err
			}
			retired = true
			return nil
		default:
			return nil
		}
		if len(target) >= maxRecoveryScopes || !durableAuthRecord(kv, routeStageRecordLimit) {
			return ErrNodeRecovery
		}
		copy := *kv
		copy.Key, copy.Value = bytes.Clone(kv.Key), bytes.Clone(kv.Value)
		target[key] = &copy
		return nil
	})
	if err != nil {
		return nil, err
	}
	if scan.digest != checkpoint.StateDigest || scan.records != checkpoint.Records ||
		scan.mirror != "maintenance:"+checkpoint.HeadDigest {
		return nil, ErrCheckpointMismatch
	}
	// A quarantined node cannot supply a new native recovery signature.
	// Keep the sealed marker and refuse to derive a partial set of challenges.
	if retired {
		return nil, ErrNodeRecoveryMissing
	}
	if len(assignments) != len(m.head.RoutedSigners) || len(activated) != len(assignments) {
		return nil, ErrNodeRecoveryMissing
	}
	historical := m.head
	historical.State = "active"
	result := make([]domain.SignedRouteStageReceipt, 0, len(assignments))
	for _, signer := range m.head.RoutedSigners {
		scope := signer.Scope
		current := assignments[routeStageAssignmentKey(checkpoint.IntentRoot, scope)]
		watermark := activated[routeStageConfirmedKey(checkpoint.IntentRoot, scope)]
		assigned, err := readStagedRouteAssignment(current, historical, scope)
		proof, valid := readSignedRouteStage(watermark, historical)
		p := proof.Receipt.Permit
		if err != nil || !valid || p.Target.Stage != domain.ActivateIngress || p.Assignment != assigned.Assignment ||
			current.ModRevision > checkpoint.ReadRevision || watermark.ModRevision > checkpoint.ReadRevision {
			return nil, ErrNodeRecovery
		}
		if err := m.verifyRouteRecoverySource(ctx, intent, checkpoint, scan.revision, historical, assigned, current, watermark, proof); err != nil {
			return nil, err
		}
		result = append(result, proof)
	}
	return result, nil
}

func (m *WriterMaintenance) verifyRouteRecoverySource(ctx context.Context, intent *clientv3.Client, checkpoint WriterCheckpoint, readRevision int64,
	historical WriterHead, assigned stagedRouteAssignment, current, watermark *mvccpb.KeyValue, proof domain.SignedRouteStageReceipt,
) error {
	p := proof.Receipt.Permit
	a, root := p.Assignment, checkpoint.IntentRoot
	keys := stagedReleaseKeys(root, a.Scope.TenantID, a.Release)
	names := []string{routeStageAssignmentHistory(root, a), routeStageOperationKey(root, a.Scope, p.OperationID),
		routeStageReceiptKey(root, a.Scope, p.OperationID), routeStagePermitKey(root, p.Target),
		routeStageConflictKey(root, p.Target, a.Fence), routeStageGuardChangeKey(root, p.Target, a.Fence),
		keys.version, keys.work, keys.audit, releaseKey(keys), keys.current, inputsKey(keys), inputFenceKey(inputsKey(keys))}
	// A native namespace cannot simultaneously belong to a legacy executor.
	names = append(names, routeStageAssignmentRecords(root, a)[2:]...)
	reads := make([]clientv3.Op, 0, len(names))
	for _, name := range names {
		reads = append(reads, clientv3.OpGet(name, clientv3.WithRev(readRevision)))
	}
	view, err := intent.Txn(ctx).Then(reads...).Commit()
	if err != nil || view == nil || view.Header == nil || view.Header.ClusterId != checkpoint.IntentID {
		return ErrCheckpoint
	}
	rows, err := transactionReads(view.Responses, len(names))
	if err != nil {
		return ErrNodeRecovery
	}
	// Check current metadata at the same revision as the full scan. Reading
	// the old checkpoint revision could conceal a later identical-byte rewrite.
	for _, row := range rows {
		if row != nil && row.ModRevision > checkpoint.ReadRevision {
			return ErrNodeRecovery
		}
	}
	if !stagedAssignmentMatchesHistory(current, rows[0]) || !immutableKV(rows[1]) ||
		!sameDurableAssignment(watermark, rows[2]) || !sameDurableAssignment(rows[3], rows[1]) ||
		watermark.ModRevision <= rows[1].ModRevision || rows[1].ModRevision <= rows[0].ModRevision ||
		rows[4] != nil || rows[5] != nil {
		return ErrNodeRecovery
	}
	for _, legacy := range rows[13:] {
		if legacy != nil {
			return ErrNodeRecovery
		}
	}
	issued, valid := readRouteStageRecord(rows[1], historical)
	generation, fenceDigest, separated := strings.Cut(issued.InputFence, ":")
	if !valid || !issued.Permit.Equal(p) || !separated || generation != strconv.FormatUint(a.Release.InputGeneration, 10) || !validDigest(fenceDigest) ||
		verifyHistory(rows[6:10], a.Scope.TenantID, a.Release.ResourceID, a.Release.Revision, a.Release.WorkID, "", "") != nil ||
		issued.ReleaseRevision != rows[9].ModRevision {
		return ErrNodeRecovery
	}
	publication, valid := readPublication(rows[9], a.Scope.TenantID, a.Release.ResourceID, a.Release.WorkID,
		a.Release.Revision, a.Release.PlanHash, a.Release.ArtifactDigest)
	if !valid || publication.InputGeneration != a.Release.InputGeneration {
		return ErrCheckpointRelease
	}
	latest, err := readCurrent(rows[10])
	inputs, inputErr := decodeCompilationInputs(rows[11], a.Scope.TenantID, a.Release.ResourceID)
	if err != nil || latest.Revision != a.Release.Revision || latest.WorkID != a.Release.WorkID || rows[10].ModRevision != rows[9].ModRevision ||
		inputErr != nil || inputs.Generation != a.Release.InputGeneration || !durableAuthRecord(rows[12], 128) ||
		string(rows[12].Value) != issued.InputFence || issued.InputFence != inputFenceValue(inputs.Generation, rows[11].Value) {
		return ErrNodeRecovery
	}
	raw, valid := readReleaseBytes(ctx, m.releaseObjects, publication)
	if !valid {
		return ErrCheckpointRelease
	}
	projected, err := compiler.ProjectStagedRouteNodeArtifact(raw, a.Scope.TenantID, stageProjectionScope(a.Scope, a.Platform), a.Release.PlanHash)
	if err != nil || !bytes.Equal(projected, assigned.Projection) {
		return ErrNodeRecovery
	}
	at, err := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	if err != nil {
		return ErrNodeRecovery
	}
	artifact, _, err := compiler.VerifyStagedRoutePermit(projected, p, at)
	if err != nil || !routedInputManifestMatches(artifact.Inputs, inputs) {
		return ErrNodeRecovery
	}
	return nil
}
