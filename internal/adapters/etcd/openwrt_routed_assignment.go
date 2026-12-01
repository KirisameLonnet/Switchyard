package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type openWrtRoutedRecord struct {
	ReleaseRevision int64                                 `json:"releaseRevision"`
	InputFence      string                                `json:"inputFence"`
	Artifact        json.RawMessage                       `json:"artifact"`
	Predecessor     domain.SignedOpenWrtBlockInstallation `json:"predecessor"`
}

type openWrtRoutedAssignment struct {
	domain.InitialBlockAssignment
	artifact   compiler.OpenWrtRoutedNodeArtifact
	conditions []clientv3.Cmp
}

func (s *Store) pinOpenWrtRoutedAssignment(ctx context.Context, p domain.InitialBlockPermit) ([]clientv3.Cmp, []byte, error) {
	publication, err := s.pinRoutedRelease(ctx, publishedBlockKeys(s.root, p), p.TargetRevision, p.InputGeneration,
		p.TenantID, p.ReleaseResourceID, p.ReleaseWorkID, p.PlanHash, p.ArtifactDigest)
	if err != nil {
		return nil, nil, ErrBlockRelease
	}
	scope := domain.NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
	artifact, err := compiler.ProjectOpenWrtRoutedArtifact(publication.raw, scope, p.PlanHash)
	if err != nil || artifact.Plan.Capability.Preparation.Program.Lease.LeaseID != p.LeaseID || !routedInputManifestMatches(artifact.Inputs, publication.inputs) {
		return nil, nil, ErrBlockRelease
	}
	proof, conditions, err := s.pinOpenWrtRoutedBase(ctx, artifact.Plan.Capability, p.ReleaseResourceID, p.PreviousRevision, p.InputGeneration)
	if err != nil {
		return nil, nil, err
	}
	projected, err := json.Marshal(artifact)
	if err != nil {
		return nil, nil, ErrBlockRelease
	}
	raw, err := json.Marshal(openWrtRoutedRecord{ReleaseRevision: publication.releaseRevision, InputFence: publication.inputFence,
		Artifact: projected, Predecessor: proof})
	if err != nil || len(raw) > maxScopedBlockArtifact {
		return nil, nil, ErrBlockRelease
	}
	return append(publication.conditions, conditions...), raw, nil
}

func (s *Store) readOpenWrtRoutedAssignment(ctx context.Context, key, operation string, p domain.InitialBlockPermit,
	assigned, reserved *mvccpb.KeyValue,
) (openWrtRoutedAssignment, error) {
	var empty openWrtRoutedAssignment
	keys := publishedBlockKeys(s.root, p)
	scoped := scopedBlockArtifactKey(key)
	fence := inputFenceKey(inputsKey(keys))
	conditions := []clientv3.Cmp{recordCondition(key, assigned), recordCondition(operation, reserved)}
	reply, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(scoped), clientv3.OpGet(keys.current), clientv3.OpGet(fence)).Commit()
	if err != nil || !reply.Succeeded {
		return empty, fmt.Errorf("%w: routed publication read: %v", ErrBlockRelease, err)
	}
	rows, err := transactionReads(reply.Responses, 3)
	if err != nil || !durableAuthRecord(rows[0], maxScopedBlockArtifact) || !immutableKV(rows[0]) || rows[0].CreateRevision != assigned.CreateRevision ||
		!durableAuthRecord(rows[1], 8<<10) || !durableAuthRecord(rows[2], 128) || rows[2].ModRevision >= assigned.CreateRevision {
		return empty, fmt.Errorf("%w: routed projection transaction", ErrBlockRelease)
	}
	var record openWrtRoutedRecord
	if json.Unmarshal(rows[0].Value, &record) != nil || record.ReleaseRevision != rows[1].ModRevision || record.InputFence != string(rows[2].Value) {
		return empty, fmt.Errorf("%w: routed publication or inputs changed", ErrBlockRelease)
	}
	canonical, err := json.Marshal(record)
	generation, digest, separated := strings.Cut(record.InputFence, ":")
	if err != nil || !bytes.Equal(canonical, rows[0].Value) || !separated || !validDigest(digest) || generation != strconv.FormatUint(p.InputGeneration, 10) {
		return empty, fmt.Errorf("%w: routed projection encoding", ErrBlockRelease)
	}
	current, err := readCurrent(rows[1])
	if err != nil || current.Revision != p.TargetRevision || current.WorkID != p.ReleaseWorkID {
		return empty, fmt.Errorf("%w: routed Work pointer", ErrBlockRelease)
	}
	scope := domain.NodeRecoveryScope{TenantID: p.TenantID, NodeID: p.NodeID, NamespaceID: p.NamespaceID}
	artifact, err := compiler.VerifyScopedOpenWrtRoutedArtifact(record.Artifact, scope, p.PlanHash)
	if err != nil || artifact.Plan.Capability.Preparation.Program.Lease.LeaseID != p.LeaseID {
		return empty, fmt.Errorf("%w: routed projection scope or plan identity", ErrBlockRelease)
	}
	prior, base, err := s.pinOpenWrtRoutedBase(ctx, artifact.Plan.Capability, p.ReleaseResourceID, p.PreviousRevision, p.InputGeneration)
	if err != nil || prior != record.Predecessor {
		return empty, fmt.Errorf("%w: routed predecessor recheck: %v", ErrBlockRelease, err)
	}
	conditions = append(conditions, recordCondition(scoped, rows[0]), recordCondition(keys.current, rows[1]), recordCondition(fence, rows[2]))
	conditions = append(conditions, base...)
	reply, err = s.txn(ctx).If(conditions...).Then(clientv3.OpGet(scoped)).Commit()
	if err != nil || !reply.Succeeded || !validBlockPermit(p, s.writer.epoch, time.Now()) {
		return empty, fmt.Errorf("%w: routed assignment fence or expiration: %v", ErrBlockRelease, err)
	}
	return openWrtRoutedAssignment{InitialBlockAssignment: domain.InitialBlockAssignment{Permit: p, Artifact: record.Artifact, OpenWrtPredecessor: &prior},
		artifact: artifact, conditions: conditions}, nil
}
