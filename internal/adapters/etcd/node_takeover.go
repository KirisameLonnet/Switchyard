package etcd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const takeoverRoundVersion = "switchyard.node-takeover-round.v1"
const takeoverResultVersion = "switchyard.node-takeover-result.v1"
const takeoverRouteRoundVersion = "switchyard.node-takeover-round.v2"
const takeoverRouteResultVersion = "switchyard.node-takeover-result.v2"

type NodeTakeoverRound struct {
	Version    string                          `json:"schemaVersion"`
	Challenges []domain.NodeTakeoverChallenge  `json:"challenges"`
	Routes     []domain.RouteTakeoverChallenge `json:"routeChallenges,omitempty"`
}

type NodeTakeoverResult struct {
	Version           string `json:"schemaVersion"`
	ReservationDigest string `json:"reservationSha256"`
	StagedIntent      string `json:"stagedIntentSha256"`
	NextEpoch         string `json:"nextEpoch"`
	NextGeneration    uint64 `json:"nextGeneration"`
	ConfirmedScopes   int    `json:"confirmedScopes"`
	EvidenceDigest    string `json:"evidenceSha256"`
}

func (m *WriterMaintenance) takeoverPrefix() string {
	return m.successorKey() + "/node-takeover/"
}

func takeoverKey(prefix, kind string, scope domain.NodeRecoveryScope) string {
	return prefix + kind + "/" + scopedRecoveryKey(scope)
}

func (p *PendingGrantRecovery) takeoverTemplates(ctx context.Context, restored *clientv3.Client, preparedMirror string) (NodeTakeoverRound, []clientv3.Cmp, error) {
	empty := NodeTakeoverRound{}
	stage, conditions, err := p.requireGrantStage(ctx, restored, preparedMirror)
	if err != nil {
		return empty, nil, err
	}
	m := p.maintenance
	checkpoint, err := m.RequireIntentCheckpoint(ctx, p.Reservation.NextHead.IntentRoot)
	if err != nil {
		return empty, nil, err
	}
	var sourceRound NodeRecoveryRound
	if len(m.head.RecoverySigners) != 0 {
		sourceRound, _, err = m.readRecoveryRound(ctx, checkpoint, p.Reservation.RecoveryID)
		if err != nil {
			return empty, nil, err
		}
	}
	reads := make([]clientv3.Op, 0, len(sourceRound.Challenges))
	for _, source := range sourceRound.Challenges {
		key := nodeReceiptKey(m.roundKey(sourceRound.RecoveryID), source.Permit.RecoveryScope())
		reads = append(reads, clientv3.OpGet(key))
	}
	var entries []*mvccpb.KeyValue
	if len(reads) != 0 {
		entries, err = m.readRecoveryEntries(ctx, conditions, reads...)
		if err != nil {
			return empty, nil, err
		}
	}
	keys, err := json.Marshal(p.Reservation.NextHead.IntentServerKeys)
	if err != nil {
		return empty, nil, domain.ErrNodeRecoveryProof
	}
	round := NodeTakeoverRound{Version: takeoverRoundVersion, Challenges: make([]domain.NodeTakeoverChallenge, 0, len(entries))}
	for i, entry := range entries {
		source := sourceRound.Challenges[i]
		signer, found := m.recoverySigner(source.Permit.RecoveryScope())
		var proof domain.SignedNodeRecovery
		if !found || !durableAuthRecord(entry, 16<<10) || !immutableKV(entry) || decode(entry.Value, &proof) != nil ||
			proof.Verify(source, signer) != nil || source.Permit.ReleaseWorkID == "" || !validPermitRelease(source.Permit) {
			return empty, nil, domain.ErrNodeRecoveryProof
		}
		head := p.Reservation.NextHead
		round.Challenges = append(round.Challenges, domain.NodeTakeoverChallenge{Version: domain.NodeTakeoverVersion, AuthorityID: head.AuthorityID,
			PreviousHeadDigest: p.Reservation.PreviousHeadDigest, PreviousGeneration: m.head.Generation, NextEpoch: head.Epoch,
			NextGeneration: head.Generation, ReservationDigest: stage.ReservationDigest, StagedIntentDigest: stage.IntentDigest,
			IntentRoot: head.IntentRoot, IntentClusterID: head.IntentClusterID, PeerKeysDigest: digestBytes(keys), Source: proof.Measurement})
	}
	if len(m.head.RoutedSigners) != 0 {
		round.Routes, err = p.routeTakeoverTemplates(ctx, checkpoint, stage, conditions)
		if err != nil {
			return empty, nil, err
		}
		round.Version = takeoverRouteRoundVersion
	}
	if len(round.Challenges)+len(round.Routes) == 0 {
		return empty, nil, ErrNodeRecoveryMissing
	}
	return round, conditions, nil
}

func (p *PendingGrantRecovery) PrepareNodeTakeover(ctx context.Context, restored *clientv3.Client) (NodeTakeoverRound, error) {
	empty := NodeTakeoverRound{}
	round, conditions, err := p.takeoverTemplates(ctx, restored, "")
	if err != nil {
		return empty, err
	}
	prefix := p.maintenance.takeoverPrefix()
	writes := make([]clientv3.Op, 0, len(round.Challenges)+1)
	for i := range round.Challenges {
		challenge := &round.Challenges[i]
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return empty, domain.ErrNodeRecoveryProof
		}
		challenge.Nonce = hex.EncodeToString(nonce[:])
		raw, err := json.Marshal(challenge)
		if err != nil || len(raw) > 16<<10 || challenge.Validate() != nil {
			return empty, domain.ErrNodeRecoveryProof
		}
		writes = append(writes, clientv3.OpPut(takeoverKey(prefix, "challenge", challenge.Source.Challenge.Permit.RecoveryScope()), string(raw)))
	}
	for i := range round.Routes {
		challenge := &round.Routes[i]
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return empty, domain.ErrNodeRecoveryProof
		}
		challenge.Nonce = hex.EncodeToString(nonce[:])
		scope := challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope
		signer, found := p.maintenance.head.routedSigner(scope)
		raw, err := json.Marshal(challenge)
		if !found || err != nil || len(raw) > routeStageRecordLimit || challenge.Validate(signer) != nil {
			return empty, domain.ErrNodeRecoveryProof
		}
		writes = append(writes, clientv3.OpPut(takeoverKey(prefix+"routes/", "challenge", scope), string(raw)))
	}
	raw, err := json.Marshal(round)
	if err != nil || len(raw) > takeoverRoundLimit(round) {
		return empty, domain.ErrNodeRecoveryProof
	}
	writes = append(writes, clientv3.OpPut(prefix+"manifest", string(raw)))
	absent := append([]clientv3.Cmp{}, conditions...)
	absent = append(absent, clientv3.Compare(clientv3.Version(prefix), "=", 0).WithPrefix())
	m := p.maintenance
	reply, err := m.authority.client.Txn(ctx).If(absent...).Then(writes...).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.ClusterId != m.authority.clusterID {
		return empty, domain.ErrNodeRecoveryProof
	}
	if reply.Succeeded {
		return round, nil
	}
	round, _, _, err = p.readTakeoverRound(ctx, round, conditions)
	return round, err
}

func (p *PendingGrantRecovery) readTakeoverRound(ctx context.Context, template NodeTakeoverRound, conditions []clientv3.Cmp) (NodeTakeoverRound, []clientv3.Cmp, *mvccpb.KeyValue, error) {
	empty := NodeTakeoverRound{}
	key := p.maintenance.takeoverPrefix() + "manifest"
	entries, err := p.maintenance.readRecoveryEntries(ctx, conditions, clientv3.OpGet(key))
	var round NodeTakeoverRound
	if err != nil || !durableAuthRecord(entries[0], takeoverRoundLimit(template)) || !immutableKV(entries[0]) ||
		decode(entries[0].Value, &round) != nil || round.Version != template.Version || len(round.Challenges)+len(round.Routes) == 0 ||
		len(round.Challenges) != len(template.Challenges) || len(round.Routes) != len(template.Routes) {
		return empty, nil, nil, domain.ErrNodeRecoveryProof
	}
	for i, existing := range round.Challenges {
		expected := template.Challenges[i]
		expected.Nonce = existing.Nonce
		if existing.Validate() != nil || existing != expected {
			return empty, nil, nil, domain.ErrNodeRecoveryProof
		}
	}
	for i, existing := range round.Routes {
		expected := template.Routes[i]
		expected.Nonce = existing.Nonce
		signer, found := p.maintenance.head.routedSigner(existing.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope)
		if !found || existing.Validate(signer) != nil || !existing.Equal(expected) {
			return empty, nil, nil, domain.ErrNodeRecoveryProof
		}
	}
	return round, append(conditions, recordCondition(key, entries[0])), entries[0], nil
}

func takeoverRoundLimit(round NodeTakeoverRound) int {
	if len(round.Routes) != 0 {
		return routeRecoveryRoundLimit
	}
	return 256 << 10
}

func (p *PendingGrantRecovery) RecordNodeTakeover(ctx context.Context, restored *clientv3.Client, proof domain.SignedNodeTakeover) error {
	template, conditions, err := p.takeoverTemplates(ctx, restored, "")
	if err != nil {
		return err
	}
	round, conditions, _, err := p.readTakeoverRound(ctx, template, conditions)
	if err != nil {
		return err
	}
	m := p.maintenance
	scope := proof.Measurement.Challenge.Source.Challenge.Permit.RecoveryScope()
	signer, found := m.recoverySigner(scope)
	if !found {
		return domain.ErrNodeRecoveryProof
	}
	for _, challenge := range round.Challenges {
		if challenge.Source.Challenge.Permit.RecoveryScope() != scope {
			continue
		}
		if proof.Verify(challenge, signer) != nil {
			return domain.ErrNodeRecoveryProof
		}
		raw, err := json.Marshal(proof)
		if err != nil || len(raw) > 16<<10 {
			return domain.ErrNodeRecoveryProof
		}
		return m.putRecoveryEvidence(ctx, conditions, takeoverKey(m.takeoverPrefix(), "receipt", scope), string(raw), 16<<10)
	}
	return domain.ErrNodeRecoveryProof
}

func (p *PendingGrantRecovery) ConfirmNodeTakeover(ctx context.Context, restored *clientv3.Client) (NodeTakeoverResult, error) {
	result, _, err := p.confirmNodeTakeover(ctx, restored, "")
	return result, err
}

func (p *PendingGrantRecovery) confirmNodeTakeover(ctx context.Context, restored *clientv3.Client, preparedMirror string) (NodeTakeoverResult, []clientv3.Cmp, error) {
	empty := NodeTakeoverResult{}
	template, conditions, err := p.takeoverTemplates(ctx, restored, preparedMirror)
	if err != nil {
		return empty, nil, err
	}
	round, conditions, manifest, err := p.readTakeoverRound(ctx, template, conditions)
	if err != nil {
		return empty, nil, err
	}
	m := p.maintenance
	prefix := m.takeoverPrefix()
	reads := make([]clientv3.Op, 0, len(round.Challenges))
	for _, challenge := range round.Challenges {
		reads = append(reads, clientv3.OpGet(takeoverKey(prefix, "receipt", challenge.Source.Challenge.Permit.RecoveryScope())))
	}
	for _, challenge := range round.Routes {
		scope := challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope
		reads = append(reads, clientv3.OpGet(takeoverKey(prefix+"routes/", "receipt", scope)))
	}
	entries, err := m.readRecoveryEntries(ctx, conditions, reads...)
	if err != nil {
		return empty, nil, err
	}
	hash := sha256.New()
	version := takeoverResultVersion
	if len(round.Routes) != 0 {
		version = takeoverRouteResultVersion
	}
	hashField(hash, []byte(version))
	hashField(hash, manifest.Value)
	scopes := make(map[domain.NodeRecoveryScope]struct{})
	for i, entry := range entries[:len(round.Challenges)] {
		if entry == nil {
			return empty, nil, ErrNodeRecoveryMissing
		}
		challenge := round.Challenges[i]
		scope := challenge.Source.Challenge.Permit.RecoveryScope()
		signer, found := m.recoverySigner(scope)
		var proof domain.SignedNodeTakeover
		if !found || !durableAuthRecord(entry, 16<<10) || !immutableKV(entry) || entry.CreateRevision <= manifest.CreateRevision ||
			decode(entry.Value, &proof) != nil || proof.Verify(challenge, signer) != nil {
			return empty, nil, domain.ErrNodeRecoveryProof
		}
		conditions = append(conditions, recordCondition(takeoverKey(prefix, "receipt", scope), entry))
		scopes[scope] = struct{}{}
		hashField(hash, entry.Value)
	}
	for i, entry := range entries[len(round.Challenges):] {
		if entry == nil {
			return empty, nil, ErrNodeRecoveryMissing
		}
		challenge := round.Routes[i]
		scope := challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope
		signer, found := m.head.routedSigner(scope)
		var proof domain.SignedRouteTakeover
		if !found || !durableAuthRecord(entry, routeStageRecordLimit) || !immutableKV(entry) || entry.CreateRevision <= manifest.CreateRevision ||
			decode(entry.Value, &proof) != nil || proof.Verify(challenge, signer) != nil {
			return empty, nil, domain.ErrNodeRecoveryProof
		}
		conditions = append(conditions, recordCondition(takeoverKey(prefix+"routes/", "receipt", scope), entry))
		scopes[scope] = struct{}{}
		hashField(hash, entry.Value)
	}
	staged := ""
	if len(round.Challenges) != 0 {
		staged = round.Challenges[0].StagedIntentDigest
	} else {
		staged = round.Routes[0].StagedIntentDigest
	}
	result := NodeTakeoverResult{Version: version, ReservationDigest: p.Grants.ReservationDigest, StagedIntent: staged,
		NextEpoch: p.Reservation.NextHead.Epoch, NextGeneration: p.Reservation.NextHead.Generation,
		ConfirmedScopes: len(scopes), EvidenceDigest: hex.EncodeToString(hash.Sum(nil))}
	raw, err := json.Marshal(result)
	if err != nil || m.putRecoveryEvidence(ctx, conditions, prefix+"verified", string(raw), 4<<10) != nil {
		return empty, nil, domain.ErrNodeRecoveryProof
	}
	return result, conditions, nil
}

// ReadNodeTakeoverChallenge uses only the sealed head and the exact node's
// immutable challenge key in the independent authority.
func (m *WriterMaintenance) ReadNodeTakeoverChallenge(ctx context.Context, root, nextEpoch string, scope domain.NodeRecoveryScope) (domain.NodeTakeoverChallenge, error) {
	empty := domain.NodeTakeoverChallenge{}
	if !m.checkpointReady(ctx, root) || !sandboxNodeID(nextEpoch) {
		return empty, domain.ErrNodeRecoveryProof
	}
	key := takeoverKey(m.takeoverPrefix(), "challenge", scope)
	entries, err := m.readRecoveryEntries(ctx, []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(m.authority.key), "=", m.revision)}, clientv3.OpGet(key))
	var challenge domain.NodeTakeoverChallenge
	signer, found := m.recoverySigner(scope)
	_, digest, signerErr := domain.NodeRecoveryPublicKey(signer.PublicKey)
	if err != nil || !found || signerErr != nil || !durableAuthRecord(entries[0], 16<<10) || !immutableKV(entries[0]) ||
		entries[0].CreateRevision <= m.revision || decode(entries[0].Value, &challenge) != nil || challenge.Validate() != nil ||
		challenge.Source.Challenge.Permit.RecoveryScope() != scope || challenge.Source.Challenge.SignerDigest != digest ||
		challenge.Source.Challenge.Permit.Epoch != m.head.Epoch || challenge.PreviousHeadDigest != m.digest ||
		challenge.PreviousGeneration != m.head.Generation || challenge.AuthorityID != m.head.AuthorityID ||
		challenge.IntentRoot != root || challenge.NextEpoch != nextEpoch ||
		challenge.IntentClusterID == m.head.IntentClusterID || challenge.IntentClusterID == m.authority.clusterID {
		return empty, domain.ErrNodeRecoveryProof
	}
	return challenge, nil
}

func TakeoverPeerVerifier(challenge domain.NodeTakeoverChallenge, keys []string) (func(tls.ConnectionState) error, error) {
	raw, err := json.Marshal(keys)
	if err != nil || !validDigests(keys) || digestBytes(raw) != challenge.PeerKeysDigest {
		return nil, domain.ErrNodeRecoveryProof
	}
	return InitialIntentPeerVerifier(WriterHead{IntentServerKeys: keys}), nil
}

func ReadTakeoverBlockArtifact(ctx context.Context, restored *clientv3.Client, challenge domain.NodeTakeoverChallenge) ([]byte, error) {
	permit := challenge.Source.Challenge.Permit
	if restored == nil || challenge.Validate() != nil || !validAuthorityPath(challenge.IntentRoot) ||
		permit.ReleaseWorkID == "" || !validPermitRelease(permit) {
		return nil, domain.ErrNodeRecoveryProof
	}
	mirror := writerHeadKey(challenge.IntentRoot)
	artifactKey := releaseKey(publishedBlockKeys(challenge.IntentRoot, permit))
	response, err := restored.Txn(ctx).If(clientv3.Compare(clientv3.Value(mirror), "=", "maintenance:"+challenge.PreviousHeadDigest),
		clientv3.Compare(clientv3.LeaseValue(mirror), "=", 0)).Then(clientv3.OpGet(artifactKey)).Commit()
	if err != nil || response == nil || response.Header == nil || response.Header.ClusterId != challenge.IntentClusterID || !response.Succeeded {
		return nil, domain.ErrNodeRecoveryProof
	}
	entries, err := transactionReads(response.Responses, 1)
	if err != nil {
		return nil, domain.ErrNodeRecoveryProof
	}
	publication, err := readBlockPublication(permit, entries[0])
	if err != nil || !publication.hasObject() {
		return publication.Artifact, err
	}
	permitKey := blockPermitKey(challenge.IntentRoot, permit.TenantID, permit.NodeID, permit.NamespaceID)
	projected, err := restored.Txn(ctx).If(clientv3.Compare(clientv3.Value(mirror), "=", "maintenance:"+challenge.PreviousHeadDigest),
		clientv3.Compare(clientv3.LeaseValue(mirror), "=", 0), recordCondition(artifactKey, entries[0])).
		Then(clientv3.OpGet(permitKey), clientv3.OpGet(scopedBlockArtifactKey(permitKey))).Commit()
	if err != nil || projected == nil || projected.Header == nil || projected.Header.ClusterId != challenge.IntentClusterID ||
		projected.Header.Revision != response.Header.Revision || !projected.Succeeded {
		return nil, domain.ErrNodeRecoveryProof
	}
	rows, err := transactionReads(projected.Responses, 2)
	var historic domain.InitialBlockPermit
	if err != nil || !durableAuthRecord(rows[0], 8<<10) || !immutableKV(rows[0]) || decode(rows[0].Value, &historic) != nil || historic != permit {
		return nil, domain.ErrNodeRecoveryProof
	}
	return readScopedBlockArtifact(permit, rows[1], rows[0])
}
