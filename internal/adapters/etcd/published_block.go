package etcd

import (
	"context"
	"errors"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrBlockRelease = errors.New("initial block publication is stale, incomplete or outside the node scope")

func validPermitRelease(permit domain.InitialBlockPermit) bool {
	if permit.ReleaseWorkID == "" {
		return permit.ReleaseResourceID == "" && permit.TargetRevision == 0 && permit.ArtifactDigest == ""
	}
	return sandboxNodeID(permit.ReleaseResourceID) && validWorkID(permit.ReleaseWorkID) &&
		permit.TargetRevision != 0 && validDigest(permit.ArtifactDigest)
}

func publishedBlockKeys(root string, permit domain.InitialBlockPermit) commitKeys {
	return keysFor(root, controller.AtomicCommit{TenantID: permit.TenantID, ResourceID: permit.ReleaseResourceID},
		permit.TargetRevision, permit.ReleaseWorkID)
}

func readCurrentBlockArtifact(permit domain.InitialBlockPermit, pointer, kv *mvccpb.KeyValue) ([]byte, error) {
	if !durableAuthRecord(pointer, 8<<10) || kv == nil || kv.CreateRevision != pointer.ModRevision {
		return nil, ErrBlockRelease
	}
	current, err := readCurrent(pointer)
	if err != nil || current.Revision != permit.TargetRevision || current.WorkID != permit.ReleaseWorkID {
		return nil, ErrBlockRelease
	}
	return readBlockArtifact(permit, kv)
}

func readBlockArtifact(permit domain.InitialBlockPermit, kv *mvccpb.KeyValue) ([]byte, error) {
	publication, ok := readPublication(kv, permit.TenantID, permit.ReleaseResourceID, permit.ReleaseWorkID,
		permit.TargetRevision, permit.PlanHash, permit.ArtifactDigest)
	if !ok || publication.hasObject() {
		return nil, ErrBlockRelease
	}
	return publication.Artifact, nil
}

func readPublication(kv *mvccpb.KeyValue, tenant, resource, work string, revision uint64, planHash, digest string) (releaseRecord, bool) {
	var publication releaseRecord
	if !durableAuthRecord(kv, 2*maxReleaseArtifact) || !immutableKV(kv) || decode(kv.Value, &publication) != nil ||
		publication.TenantID != tenant || publication.ResourceID != resource ||
		publication.WorkID != work || publication.Revision != revision ||
		publication.PlanHash != planHash || publication.InputGeneration == 0 {
		return releaseRecord{}, false
	}
	if publication.hasObject() {
		if publication.Artifact != nil || publication.ObjectSize <= maxReleaseArtifact || !publication.objectReference().Valid() || publication.ObjectDigest != digest {
			return releaseRecord{}, false
		}
	} else if len(publication.Artifact) == 0 || len(publication.Artifact) > maxReleaseArtifact || digestBytes(publication.Artifact) != digest {
		return releaseRecord{}, false
	}
	return publication, true
}

// pinInitialBlockRelease checks the immutable publication and exact current
// pointer before preparing the final assignment transaction. The final
// transaction compares every proof revision.
func (s *Store) pinInitialBlockRelease(ctx context.Context, permit domain.InitialBlockPermit) ([]clientv3.Cmp, error) {
	keys := publishedBlockKeys(s.root, permit)
	names := append([]string{keys.current}, historyKeys(keys)...)
	ops := make([]clientv3.Op, 0, len(names))
	for _, key := range names {
		ops = append(ops, clientv3.OpGet(key))
	}
	reply, err := s.txn(ctx).Then(ops...).Commit()
	if err != nil {
		return nil, errors.Join(ErrBlockRelease, err)
	}
	records, err := transactionReads(reply.Responses, len(names))
	if err != nil {
		return nil, ErrBlockRelease
	}
	pointer, version, artifact := records[0], records[1], records[4]
	raw, err := readCurrentBlockArtifact(permit, pointer, artifact)
	if err != nil || !durableAuthRecord(version, 2*maxIntentBytes) {
		return nil, ErrBlockRelease
	}
	current, _ := readCurrent(pointer)
	if verifyHistory(records[1:], permit.TenantID, permit.ReleaseResourceID, permit.TargetRevision, permit.ReleaseWorkID, current.Digest, "") != nil {
		return nil, ErrBlockRelease
	}
	program, err := compiler.VerifyLinuxBlockArtifact(raw, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.PlanHash)
	if err != nil || program.LeaseID != permit.LeaseID {
		return nil, ErrBlockRelease
	}
	conditions := make([]clientv3.Cmp, 0, len(names))
	for i, key := range names {
		conditions = append(conditions, recordCondition(key, records[i]))
	}
	return conditions, nil
}
