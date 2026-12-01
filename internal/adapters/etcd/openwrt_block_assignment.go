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

type openWrtBlockRecord struct {
	ReleaseRevision int64                                  `json:"releaseRevision"`
	InputFence      string                                 `json:"inputFence"`
	Artifact        json.RawMessage                        `json:"artifact"`
	Predecessor     *domain.SignedOpenWrtBlockInstallation `json:"predecessor,omitempty"`
}

type openWrtBlockAssignment struct {
	artifact    []byte
	program     domain.OpenWrtForwardBlockPlan
	predecessor *domain.SignedOpenWrtBlockInstallation
	conditions  []clientv3.Cmp
}

func (s *Store) pinOpenWrtBlockRelease(ctx context.Context, permit domain.InitialBlockPermit) ([]clientv3.Cmp, []byte, error) {
	keys := publishedBlockKeys(s.root, permit)
	release, err := s.pinRoutedRelease(ctx, keys, permit.TargetRevision, permit.InputGeneration, permit.TenantID,
		permit.ReleaseResourceID, permit.ReleaseWorkID, permit.PlanHash, permit.ArtifactDigest)
	if err != nil {
		return nil, nil, ErrBlockRelease
	}
	artifact, err := compiler.ProjectOpenWrtBlockArtifact(release.raw, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.PlanHash)
	if err != nil || artifact.Plan.Program.Lease.LeaseID != permit.LeaseID || !routedInputManifestMatches(artifact.Inputs, release.inputs) {
		return nil, nil, ErrBlockRelease
	}
	projection, err := json.Marshal(artifact)
	if err != nil {
		return nil, nil, ErrBlockRelease
	}
	conditions, predecessor, err := s.pinOpenWrtPredecessor(ctx, permit, artifact.Plan.Program)
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(openWrtBlockRecord{ReleaseRevision: release.releaseRevision, InputFence: release.inputFence, Artifact: projection, Predecessor: predecessor})
	if err != nil || len(raw) > maxScopedBlockArtifact {
		return nil, nil, ErrBlockRelease
	}
	return append(release.conditions, conditions...), raw, nil
}

func (s *Store) validateOpenWrtPredecessor(permit domain.InitialBlockPermit, program domain.OpenWrtForwardBlockPlan, previous *domain.SignedOpenWrtBlockInstallation) bool {
	if permit.PreviousRevision == 0 {
		return previous == nil && program.PreviousReceiptDigest == "" && !program.Remove
	}
	if previous == nil {
		return false
	}
	old := previous.Installation
	scope := domain.NodeRecoveryScope{TenantID: permit.TenantID, NodeID: permit.NodeID, NamespaceID: permit.NamespaceID}
	raw, err := json.Marshal(previous)
	return err == nil && program.PreviousReceiptDigest == digestBytes(raw) && old.Scope() == scope &&
		validOpenWrtBlockReceipt(*previous, s.writer.head, scope) && old.Permit.ReleaseResourceID == permit.ReleaseResourceID &&
		old.Permit.TargetRevision == permit.PreviousRevision && old.Permit.InputGeneration < permit.InputGeneration &&
		old.Permit.LeaseID == permit.LeaseID && old.DefinitionsDigest == program.Expected.DefinitionsDigest
}

func (s *Store) pinOpenWrtPredecessor(ctx context.Context, permit domain.InitialBlockPermit, program domain.OpenWrtForwardBlockPlan) ([]clientv3.Cmp, *domain.SignedOpenWrtBlockInstallation, error) {
	if permit.PreviousRevision == 0 {
		if !s.validateOpenWrtPredecessor(permit, program, nil) {
			return nil, nil, ErrBlockRelease
		}
		return nil, nil, nil
	}
	scope := domain.NodeRecoveryScope{TenantID: permit.TenantID, NodeID: permit.NodeID, NamespaceID: permit.NamespaceID}
	_, watermark := openWrtBlockReceiptKeys(s.root, scope, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(watermark)).Commit()
	if err != nil {
		return nil, nil, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	var previous domain.SignedOpenWrtBlockInstallation
	if err != nil || !durableAuthRecord(rows[0], maxRoutedReceipt) || decode(rows[0].Value, &previous) != nil ||
		!s.validateOpenWrtPredecessor(permit, program, &previous) || digestBytes(rows[0].Value) != program.PreviousReceiptDigest {
		return nil, nil, ErrBlockRelease
	}
	history, _ := openWrtBlockReceiptKeys(s.root, scope, previous.Installation.Permit.OperationID)
	conditions := []clientv3.Cmp{recordCondition(watermark, rows[0])}
	reply, err = s.txn(ctx).If(conditions...).Then(clientv3.OpGet(history)).Commit()
	if err != nil || !reply.Succeeded {
		return nil, nil, ErrBlockRelease
	}
	proof, err := transactionReads(reply.Responses, 1)
	if err != nil || !sameDurableAssignment(rows[0], proof[0]) {
		return nil, nil, ErrBlockRelease
	}
	return append(conditions, recordCondition(history, proof[0])), &previous, nil
}

func (s *Store) readOpenWrtBlockAssignment(ctx context.Context, key, operation string, permit domain.InitialBlockPermit,
	assigned, reserved *mvccpb.KeyValue,
) (openWrtBlockAssignment, error) {
	var empty openWrtBlockAssignment
	keys := publishedBlockKeys(s.root, permit)
	scoped := scopedBlockArtifactKey(key)
	inputFence := inputFenceKey(inputsKey(keys))
	conditions := []clientv3.Cmp{recordCondition(key, assigned), recordCondition(operation, reserved)}
	reply, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(scoped), clientv3.OpGet(keys.current), clientv3.OpGet(inputFence)).Commit()
	if err != nil || !reply.Succeeded {
		return empty, ErrBlockRelease
	}
	rows, err := transactionReads(reply.Responses, 3)
	if err != nil || !durableAuthRecord(rows[0], maxScopedBlockArtifact) || !immutableKV(rows[0]) ||
		rows[0].CreateRevision != assigned.CreateRevision || !durableAuthRecord(rows[1], 8<<10) || !durableAuthRecord(rows[2], 128) ||
		rows[2].ModRevision >= assigned.CreateRevision {
		return empty, ErrBlockRelease
	}
	var record openWrtBlockRecord
	if json.Unmarshal(rows[0].Value, &record) != nil || record.ReleaseRevision != rows[1].ModRevision || record.InputFence != string(rows[2].Value) {
		return empty, ErrBlockRelease
	}
	canonical, err := json.Marshal(record)
	generation, digest, separated := strings.Cut(record.InputFence, ":")
	if err != nil || !bytes.Equal(canonical, rows[0].Value) || !separated || !validDigest(digest) ||
		generation != strconv.FormatUint(permit.InputGeneration, 10) {
		return empty, ErrBlockRelease
	}
	current, err := readCurrent(rows[1])
	if err != nil || current.Revision != permit.TargetRevision || current.WorkID != permit.ReleaseWorkID {
		return empty, ErrBlockRelease
	}
	artifact, err := compiler.VerifyScopedOpenWrtBlockArtifact(record.Artifact, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.PlanHash)
	if err != nil || artifact.Plan.Program.Lease.LeaseID != permit.LeaseID || !validBlockPermit(permit, s.writer.epoch, time.Now()) ||
		!s.validateOpenWrtPredecessor(permit, artifact.Plan.Program, record.Predecessor) {
		return empty, ErrBlockRelease
	}
	return openWrtBlockAssignment{artifact: record.Artifact, program: artifact.Plan.Program, predecessor: record.Predecessor, conditions: append(conditions,
		recordCondition(scoped, rows[0]), recordCondition(keys.current, rows[1]), recordCondition(inputFence, rows[2]))}, nil
}
