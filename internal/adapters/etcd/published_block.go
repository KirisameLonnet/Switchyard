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

const maxScopedBlockArtifact = 1 << 20

func validPermitRelease(permit domain.InitialBlockPermit) bool {
	switch permit.Platform {
	case "":
		if permit.InputGeneration != 0 || permit.PreviousRevision != 0 {
			return false
		}
	case domain.InitialBlockOpenWrtFW4:
		if permit.ReleaseWorkID == "" || permit.InputGeneration == 0 || permit.PreviousRevision >= permit.TargetRevision {
			return false
		}
	case domain.InitialBlockOpenWrtPolicy:
		if permit.ReleaseWorkID == "" || permit.InputGeneration == 0 || permit.PreviousRevision >= permit.TargetRevision || permit.TargetRevision-permit.PreviousRevision != 1 {
			return false
		}
	case domain.InitialBlockOpenWrtRouted:
		if permit.ReleaseWorkID == "" || permit.InputGeneration == 0 || permit.PreviousRevision == 0 ||
			permit.PreviousRevision >= permit.TargetRevision || permit.TargetRevision-permit.PreviousRevision != 1 {
			return false
		}
	default:
		return false
	}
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

func readCurrentBlockPublication(permit domain.InitialBlockPermit, pointer, kv *mvccpb.KeyValue) (releaseRecord, error) {
	if !durableAuthRecord(pointer, 8<<10) || kv == nil || kv.CreateRevision != pointer.ModRevision {
		return releaseRecord{}, ErrBlockRelease
	}
	current, err := readCurrent(pointer)
	if err != nil || current.Revision != permit.TargetRevision || current.WorkID != permit.ReleaseWorkID {
		return releaseRecord{}, ErrBlockRelease
	}
	return readBlockPublication(permit, kv)
}

func readBlockPublication(permit domain.InitialBlockPermit, kv *mvccpb.KeyValue) (releaseRecord, error) {
	publication, ok := readPublication(kv, permit.TenantID, permit.ReleaseResourceID, permit.ReleaseWorkID,
		permit.TargetRevision, permit.PlanHash, permit.ArtifactDigest)
	if !ok {
		return releaseRecord{}, ErrBlockRelease
	}
	return publication, nil
}

func scopedBlockArtifactKey(permitKey string) string { return permitKey + "-artifact" }

func readScopedBlockArtifact(permit domain.InitialBlockPermit, proof, permitKV *mvccpb.KeyValue) ([]byte, error) {
	if !durableAuthRecord(proof, maxScopedBlockArtifact) || !immutableKV(proof) || !immutableKV(permitKV) || proof.CreateRevision != permitKV.CreateRevision {
		return nil, ErrBlockRelease
	}
	program, err := compiler.VerifyScopedLinuxBlockArtifact(proof.Value, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.PlanHash)
	if err != nil || program.LeaseID != permit.LeaseID {
		return nil, ErrBlockRelease
	}
	return proof.Value, nil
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
func (s *Store) pinInitialBlockRelease(ctx context.Context, permit domain.InitialBlockPermit) ([]clientv3.Cmp, []byte, error) {
	if permit.Platform == domain.InitialBlockOpenWrtFW4 {
		return s.pinOpenWrtBlockRelease(ctx, permit)
	}
	if permit.Platform == domain.InitialBlockOpenWrtPolicy {
		return s.pinOpenWrtPolicyAssignment(ctx, permit)
	}
	if permit.Platform == domain.InitialBlockOpenWrtRouted {
		return s.pinOpenWrtRoutedAssignment(ctx, permit)
	}
	keys := publishedBlockKeys(s.root, permit)
	names := append([]string{keys.current}, historyKeys(keys)...)
	ops := make([]clientv3.Op, 0, len(names))
	for _, key := range names {
		ops = append(ops, clientv3.OpGet(key))
	}
	reply, err := s.txn(ctx).Then(ops...).Commit()
	if err != nil {
		return nil, nil, errors.Join(ErrBlockRelease, err)
	}
	records, err := transactionReads(reply.Responses, len(names))
	if err != nil {
		return nil, nil, ErrBlockRelease
	}
	pointer, version, artifact := records[0], records[1], records[4]
	publication, err := readCurrentBlockPublication(permit, pointer, artifact)
	if err != nil || !durableAuthRecord(version, 2*maxIntentBytes) {
		return nil, nil, ErrBlockRelease
	}
	current, _ := readCurrent(pointer)
	if verifyHistory(records[1:], permit.TenantID, permit.ReleaseResourceID, permit.TargetRevision, permit.ReleaseWorkID, current.Digest, "") != nil {
		return nil, nil, ErrBlockRelease
	}
	raw, valid := s.releaseBytes(ctx, publication)
	if !valid {
		return nil, nil, ErrBlockRelease
	}
	var projection []byte
	if publication.hasObject() {
		projection, err = compiler.ProjectLinuxBlockArtifact(raw, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.PlanHash)
		if err != nil || len(projection) > maxScopedBlockArtifact {
			return nil, nil, ErrBlockRelease
		}
		raw = projection
	}
	program, err := compiler.VerifyLinuxBlockArtifact(raw, permit.TenantID, permit.NodeID, permit.NamespaceID, permit.PlanHash)
	if err != nil || program.LeaseID != permit.LeaseID {
		return nil, nil, ErrBlockRelease
	}
	conditions := make([]clientv3.Cmp, 0, len(names))
	for i, key := range names {
		conditions = append(conditions, recordCondition(key, records[i]))
	}
	return conditions, projection, nil
}
