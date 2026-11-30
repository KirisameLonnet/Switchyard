package etcd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func (p *PendingGrantRecovery) routeTakeoverTemplates(ctx context.Context, checkpoint WriterCheckpoint, stage RecoveryGrantStageResult,
	conditions []clientv3.Cmp,
) ([]domain.RouteTakeoverChallenge, error) {
	m := p.maintenance
	round, _, err := m.readRouteRecoveryRound(ctx, checkpoint, p.Reservation.RecoveryID)
	if err != nil {
		return nil, err
	}
	reads := make([]clientv3.Op, 0, len(round.Challenges))
	for _, c := range round.Challenges {
		reads = append(reads, clientv3.OpGet(nodeReceiptKey(m.routeRecoveryKey(round.RecoveryID), c.Activation.Receipt.Permit.Target.Scope)))
	}
	rows, err := m.readRecoveryEntries(ctx, conditions, reads...)
	if err != nil {
		return nil, err
	}
	head := p.Reservation.NextHead
	keys, err := json.Marshal(head.IntentServerKeys)
	if err != nil {
		return nil, err
	}
	head.State = "active"
	rawHead, err := json.Marshal(head)
	if err != nil {
		return nil, err
	}
	result := make([]domain.RouteTakeoverChallenge, 0, len(rows))
	for i, row := range rows {
		source := round.Challenges[i]
		signer, found := m.head.routedSigner(source.Activation.Receipt.Permit.Target.Scope)
		var proof domain.SignedRouteRecovery
		if !found || !durableAuthRecord(row, routeStageRecordLimit) || !immutableKV(row) || decode(row.Value, &proof) != nil ||
			proof.Verify(source, signer) != nil {
			return nil, domain.ErrNodeRecoveryProof
		}
		result = append(result, domain.RouteTakeoverChallenge{Version: domain.RouteTakeoverChallengeVersion,
			AuthorityID: head.AuthorityID, PreviousHeadDigest: m.digest, PreviousGeneration: m.head.Generation,
			NextEpoch: head.Epoch, NextGeneration: head.Generation, NextHeadDigest: digestBytes(rawHead), IntentRoot: head.IntentRoot,
			IntentClusterID: head.IntentClusterID, PeerKeysDigest: digestBytes(keys), ReservationDigest: stage.ReservationDigest,
			StagedIntentDigest: stage.IntentDigest, Source: proof})
	}
	return result, nil
}

func (p *PendingGrantRecovery) RecordRouteTakeover(ctx context.Context, restored *clientv3.Client, proof domain.SignedRouteTakeover) error {
	template, conditions, err := p.takeoverTemplates(ctx, restored, "")
	if err != nil {
		return err
	}
	round, conditions, _, err := p.readTakeoverRound(ctx, template, conditions)
	if err != nil {
		return err
	}
	m := p.maintenance
	scope := proof.Measurement.Challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope
	signer, found := m.head.routedSigner(scope)
	for _, challenge := range round.Routes {
		if challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope != scope {
			continue
		}
		if !found || proof.Verify(challenge, signer) != nil {
			return domain.ErrNodeRecoveryProof
		}
		raw, err := json.Marshal(proof)
		if err != nil || len(raw) > routeStageRecordLimit {
			return domain.ErrNodeRecoveryProof
		}
		return m.putRecoveryEvidence(ctx, conditions, takeoverKey(m.takeoverPrefix()+"routes/", "receipt", scope), string(raw), routeStageRecordLimit)
	}
	return domain.ErrNodeRecoveryProof
}

// The node reads only its immutable challenge and the sealed checkpoint/head
// from the independent authority. The reserved successor is not yet active.
func (m *WriterMaintenance) ReadRouteTakeoverChallenge(ctx context.Context, root, epoch string, scope domain.NodeRecoveryScope) (domain.RouteTakeoverChallenge, error) {
	var empty domain.RouteTakeoverChallenge
	checkpoint, err := m.RequireIntentCheckpoint(ctx, root)
	if err != nil || !sandboxNodeID(epoch) {
		return empty, domain.ErrNodeRecoveryProof
	}
	conditions, err := m.sealedCheckpointCAS(checkpoint)
	if err != nil {
		return empty, err
	}
	rows, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(takeoverKey(m.takeoverPrefix()+"routes/", "challenge", scope)))
	var c domain.RouteTakeoverChallenge
	signer, found := m.head.routedSigner(scope)
	if err != nil || !found || !durableAuthRecord(rows[0], routeStageRecordLimit) || !immutableKV(rows[0]) || rows[0].CreateRevision <= m.revision ||
		decode(rows[0].Value, &c) != nil || c.Validate(signer) != nil {
		return empty, domain.ErrNodeRecoveryProof
	}
	source := c.Source.Measurement.Challenge
	if c.AuthorityID != m.head.AuthorityID || c.PreviousHeadDigest != m.digest || c.PreviousGeneration != m.head.Generation || c.NextEpoch != epoch ||
		c.IntentRoot != root || c.IntentClusterID == m.authority.clusterID ||
		source.Epoch != m.head.Epoch || source.IntentClusterID != m.head.IntentClusterID || source.CheckpointDigest != checkpoint.StateDigest {
		return empty, domain.ErrNodeRecoveryProof
	}
	return c, nil
}

func RouteTakeoverPeerVerifier(c domain.RouteTakeoverChallenge, keys []string) (func(tls.ConnectionState) error, error) {
	raw, err := json.Marshal(keys)
	if err != nil || !validDigests(keys) || digestBytes(raw) != c.PeerKeysDigest {
		return nil, domain.ErrNodeRecoveryProof
	}
	return InitialIntentPeerVerifier(WriterHead{IntentServerKeys: keys}), nil
}

// ReadRouteTakeoverProjection verifies the copied native history at one
// restored-cluster transaction. It needs only the node's scoped records; it
// never falls back to the retired cluster, a cache, or an object-store grant.
func (m *WriterMaintenance) ReadRouteTakeoverProjection(ctx context.Context, restored *clientv3.Client, expected domain.RouteTakeoverChallenge) ([]byte, error) {
	source := expected.Source.Measurement.Challenge
	p := source.Activation.Receipt.Permit
	read := func() error {
		current, err := m.ReadRouteTakeoverChallenge(ctx, expected.IntentRoot, expected.NextEpoch, p.Target.Scope)
		if err != nil || !current.Equal(expected) {
			return domain.ErrNodeRecoveryProof
		}
		return nil
	}
	if restored == nil || read() != nil {
		return nil, domain.ErrNodeRecoveryProof
	}
	checkpoint, err := m.RequireIntentCheckpoint(ctx, expected.IntentRoot)
	if err != nil {
		return nil, err
	}
	a, root := p.Assignment, expected.IntentRoot
	names := []string{writerHeadKey(root), routeStageAssignmentKey(root, p.Target.Scope), routeStageAssignmentHistory(root, a),
		routeStageConfirmedKey(root, p.Target.Scope), routeStageOperationKey(root, p.Target.Scope, p.OperationID),
		routeStageReceiptKey(root, p.Target.Scope, p.OperationID), routeStagePermitKey(root, p.Target)}
	view, err := restored.Txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil || view == nil || view.Header == nil || view.Header.ClusterId != expected.IntentClusterID {
		return nil, domain.ErrNodeRecoveryProof
	}
	rows, err := transactionReads(view.Responses, len(names))
	if err != nil || !durableAuthRecord(rows[0], 256) ||
		(string(rows[0].Value) != "maintenance:"+m.digest && string(rows[0].Value) != expected.NextHeadDigest) {
		return nil, domain.ErrNodeRecoveryProof
	}
	for _, row := range rows[1:] {
		if !durableAuthRecord(row, routeStageRecordLimit) || row.ModRevision > checkpoint.ReadRevision {
			return nil, domain.ErrNodeRecoveryProof
		}
	}
	historical := m.head
	historical.State = "active"
	assigned, err := readStagedRouteAssignment(rows[1], historical, p.Target.Scope)
	issued, valid := readRouteStageRecord(rows[4], historical)
	raw, marshalErr := json.Marshal(source.Activation)
	if err != nil || assigned.Assignment != a || !stagedAssignmentMatchesHistory(rows[1], rows[2]) ||
		!sameDurableAssignment(rows[3], rows[5]) || !sameDurableAssignment(rows[6], rows[4]) ||
		!immutableKV(rows[4]) || rows[4].ModRevision <= rows[2].ModRevision || rows[5].ModRevision <= rows[4].ModRevision ||
		!valid || !issued.Permit.Equal(p) || marshalErr != nil || !bytes.Equal(rows[5].Value, raw) {
		return nil, domain.ErrNodeRecoveryProof
	}
	at, err := time.Parse(time.RFC3339Nano, source.Activation.Receipt.ObservedAt)
	if err != nil {
		return nil, domain.ErrNodeRecoveryProof
	}
	if _, _, err := compiler.VerifyStagedRoutePermit(assigned.Projection, p, at); err != nil || read() != nil {
		return nil, domain.ErrNodeRecoveryProof
	}
	return bytes.Clone(assigned.Projection), nil
}
