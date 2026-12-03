package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type openWrtPolicyRecord struct {
	ReleaseRevision int64                                   `json:"releaseRevision"`
	InputFence      string                                  `json:"inputFence"`
	Artifact        json.RawMessage                         `json:"artifact"`
	Predecessor     *domain.SignedOpenWrtRoutedInstallation `json:"predecessor,omitempty"`
}

type openWrtPolicyAssignment struct {
	domain.InitialBlockAssignment
	artifact    compiler.OpenWrtPolicyNodeArtifact
	predecessor *domain.SignedOpenWrtRoutedInstallation
	conditions  []clientv3.Cmp
}

func (s *Store) pinOpenWrtPolicyBase(ctx context.Context, p domain.InitialBlockPermit, prepared domain.OpenWrtPolicyPreparation) (*domain.SignedOpenWrtRoutedInstallation, []clientv3.Cmp, error) {
	scope := domain.NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
	_, key := openWrtRoutedReceiptKeys(s.root, scope, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return nil, nil, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return nil, nil, ErrBlockRelease
	}
	conditions := []clientv3.Cmp{recordCondition(key, rows[0])}
	if p.PreviousRevision == 0 {
		if rows[0] != nil {
			return nil, nil, ErrBlockRelease
		}
		return nil, conditions, nil
	}
	var prior domain.SignedOpenWrtRoutedInstallation
	if !durableAuthRecord(rows[0], maxRoutedReceipt) || decode(rows[0].Value, &prior) != nil || !validOpenWrtRoutedReceipt(prior, s.writer.head, scope) {
		return nil, nil, ErrBlockRelease
	}
	i := prior.Installation
	old := i.Permit
	if old.Platform != domain.InitialBlockOpenWrtPolicy || old.TargetRevision != p.PreviousRevision || old.ReleaseResourceID != p.ReleaseResourceID || old.LeaseID != p.LeaseID ||
		i.DefinitionsDigest != prepared.Expected.DefinitionsDigest || i.ForwardDigest != prepared.PriorForwardDigest || i.ClassifierDigest != prepared.PriorClassifierDigest ||
		i.ForwardJumpDigest != prepared.Expected.JumpDigest || i.ClassifierJumpDigest != prepared.ClassifierJumpDigest {
		return nil, nil, ErrBlockRelease
	}
	history, _ := openWrtRoutedReceiptKeys(s.root, scope, old.OperationID)
	read, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(history)).Commit()
	if err != nil || !read.Succeeded {
		return nil, nil, ErrBlockRelease
	}
	records, err := transactionReads(read.Responses, 1)
	if err != nil || !sameDurableAssignment(rows[0], records[0]) {
		return nil, nil, ErrBlockRelease
	}
	return &prior, append(conditions, recordCondition(history, records[0])), nil
}

func (s *Store) pinOpenWrtPolicyAssignment(ctx context.Context, p domain.InitialBlockPermit) ([]clientv3.Cmp, []byte, error) {
	publication, err := s.pinRoutedRelease(ctx, publishedBlockKeys(s.root, p), p.TargetRevision, p.InputGeneration, p.TenantID, p.ReleaseResourceID, p.ReleaseWorkID, p.PlanHash, p.ArtifactDigest)
	if err != nil {
		return nil, nil, err
	}
	scope := domain.NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
	a, err := compiler.ProjectOpenWrtPolicyArtifact(publication.raw, scope, p.PlanHash)
	if err != nil || a.Plan.Model.Lease.LeaseID != p.LeaseID || !routedInputManifestMatches(a.Inputs, publication.inputs) {
		return nil, nil, ErrBlockRelease
	}
	prior, base, err := s.pinOpenWrtPolicyBase(ctx, p, a.Plan.Preparation)
	if err != nil {
		return nil, nil, err
	}
	artifact, err := json.Marshal(a)
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(openWrtPolicyRecord{publication.releaseRevision, publication.inputFence, artifact, prior})
	if err != nil || len(raw) > maxScopedBlockArtifact {
		return nil, nil, ErrBlockRelease
	}
	return append(publication.conditions, base...), raw, nil
}

func (s *Store) readOpenWrtPolicyAssignment(ctx context.Context, key, operation string, p domain.InitialBlockPermit, assigned, reserved *mvccpb.KeyValue, checkCurrent bool) (openWrtPolicyAssignment, error) {
	var empty openWrtPolicyAssignment
	keys := publishedBlockKeys(s.root, p)
	scoped := scopedBlockArtifactKey(key)
	fence := inputFenceKey(inputsKey(keys))
	conditions := []clientv3.Cmp{recordCondition(key, assigned), recordCondition(operation, reserved)}
	currentKey := openWrtPolicyCurrentKey(s.root, p.RecoveryScope())
	auto := strings.HasPrefix(p.OperationID, openWrtPolicyAutoPrefix)
	reads := []clientv3.Op{clientv3.OpGet(scoped), clientv3.OpGet(keys.current), clientv3.OpGet(fence)}
	if auto || checkCurrent {
		reads = append(reads, clientv3.OpGet(currentKey))
	}
	reply, err := s.txn(ctx).If(conditions...).Then(reads...).Commit()
	if err != nil || !reply.Succeeded {
		return empty, ErrBlockRelease
	}
	rows, err := transactionReads(reply.Responses, len(reads))
	if err != nil || !durableAuthRecord(rows[0], maxScopedBlockArtifact) || !immutableKV(rows[0]) || rows[0].CreateRevision != assigned.CreateRevision ||
		!durableAuthRecord(rows[1], 8<<10) || !durableAuthRecord(rows[2], 128) || rows[2].ModRevision >= assigned.CreateRevision {
		return empty, ErrBlockRelease
	}
	if auto || checkCurrent {
		current := rows[3]
		if auto && (current == nil || !bytes.Equal(current.Value, assigned.Value) || current.ModRevision != assigned.CreateRevision || current.Lease != 0) ||
			!auto && current != nil {
			return empty, ErrBlockRelease
		}
		conditions = append(conditions, recordCondition(currentKey, current))
	}
	var record openWrtPolicyRecord
	if json.Unmarshal(rows[0].Value, &record) != nil || record.ReleaseRevision != rows[1].ModRevision || record.InputFence != string(rows[2].Value) {
		return empty, ErrBlockRelease
	}
	canonical, err := json.Marshal(record)
	generation, digest, ok := strings.Cut(record.InputFence, ":")
	if err != nil || !bytes.Equal(canonical, rows[0].Value) || !ok || !validDigest(digest) || generation != strconv.FormatUint(p.InputGeneration, 10) {
		return empty, ErrBlockRelease
	}
	current, err := readCurrent(rows[1])
	if err != nil || current.Revision != p.TargetRevision || current.WorkID != p.ReleaseWorkID {
		return empty, ErrBlockRelease
	}
	scope := domain.NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
	a, err := compiler.VerifyScopedOpenWrtPolicyArtifact(record.Artifact, scope, p.PlanHash)
	if err != nil || a.Plan.Model.Lease.LeaseID != p.LeaseID {
		return empty, ErrBlockRelease
	}
	prior, base, err := s.pinOpenWrtPolicyBase(ctx, p, a.Plan.Preparation)
	if err != nil || (prior == nil) != (record.Predecessor == nil) || prior != nil && *prior != *record.Predecessor {
		return empty, ErrBlockRelease
	}
	conditions = append(conditions, recordCondition(scoped, rows[0]), recordCondition(keys.current, rows[1]), recordCondition(fence, rows[2]))
	conditions = append(conditions, base...)
	reply, err = s.txn(ctx).If(conditions...).Then(clientv3.OpGet(scoped)).Commit()
	if err != nil || !reply.Succeeded || !validBlockPermit(p, s.writer.epoch, time.Now()) {
		return empty, ErrBlockRelease
	}
	return openWrtPolicyAssignment{domain.InitialBlockAssignment{Permit: p, Artifact: record.Artifact}, a, prior, conditions}, nil
}

func (s *Store) recordOpenWrtPolicyInstallation(ctx context.Context, i domain.OpenWrtRoutedInstallation, raw []byte) (bool, error) {
	p := i.Permit
	history, watermark := openWrtRoutedReceiptKeys(s.root, i.Scope(), p.OperationID)
	read, err := s.txn(ctx).Then(clientv3.OpGet(history)).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(read.Responses, 1)
	if err != nil {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	if rows[0] != nil {
		return false, func() error {
			if !durableAuthRecord(rows[0], maxRoutedReceipt) || !immutableKV(rows[0]) || !bytes.Equal(rows[0].Value, raw) {
				return domain.ErrOpenWrtRoutedReceipt
			}
			return nil
		}()
	}
	key := blockAssignmentKey(s.root, p)
	operation := openWrtPolicyOperationKey(s.root, i.Scope(), p.OperationID)
	read, err = s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return false, err
	}
	permit, err := readBlockPermit(read, key, p.TenantID, p.NodeID, p.NamespaceID, p.OperationID)
	if err != nil || permit != p {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	rows, err = transactionReads(read.Responses, 2)
	if err != nil {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	a, err := s.readOpenWrtPolicyAssignment(ctx, key, operation, p, rows[0], rows[1], true)
	if err != nil {
		return false, err
	}
	prepared := a.artifact.Plan.Preparation
	if i.DefinitionsDigest != prepared.CandidateDefinitionsDigest || i.ForwardJumpDigest != prepared.Expected.JumpDigest || i.ClassifierJumpDigest != prepared.ClassifierJumpDigest ||
		i.RoutingDigest != prepared.RoutingDigest || i.ReplyDigest != prepared.RoutingDigest || a.predecessor != nil && i.ManagementDigest != a.predecessor.Installation.ManagementDigest {
		return false, domain.ErrOpenWrtRoutedReceipt
	}
	conditions := append(a.conditions, recordCondition(history, nil))
	conditions = append(conditions, recordCondition(routeStageAssignmentKey(s.root, i.Scope()), nil))
	written, err := s.txn(ctx).If(conditions...).Then(clientv3.OpPut(history, string(raw)), clientv3.OpPut(watermark, string(raw))).Commit()
	return err == nil && !written.Succeeded, err
}
