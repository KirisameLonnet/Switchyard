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
	ReleaseRevision int64           `json:"releaseRevision"`
	InputFence      string          `json:"inputFence"`
	Artifact        json.RawMessage `json:"artifact"`
}

type openWrtBlockAssignment struct {
	artifact   []byte
	program    domain.OpenWrtForwardBlockPlan
	conditions []clientv3.Cmp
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
	raw, err := json.Marshal(openWrtBlockRecord{ReleaseRevision: release.releaseRevision, InputFence: release.inputFence, Artifact: projection})
	if err != nil || len(raw) > maxScopedBlockArtifact {
		return nil, nil, ErrBlockRelease
	}
	return release.conditions, raw, nil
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
	if err != nil || artifact.Plan.Program.Lease.LeaseID != permit.LeaseID || !validBlockPermit(permit, s.writer.epoch, time.Now()) {
		return empty, ErrBlockRelease
	}
	return openWrtBlockAssignment{artifact: record.Artifact, program: artifact.Plan.Program, conditions: append(conditions,
		recordCondition(scoped, rows[0]), recordCondition(keys.current, rows[1]), recordCondition(inputFence, rows[2]))}, nil
}
