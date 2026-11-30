package authorizer

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type snapshotDigests struct {
	commit string
	read   string
}

// DescribeSnapshot derives the descriptor that the authorization writer must
// publish with a verified PostgreSQL revision. Deriving a descriptor does not
// establish the provenance or completeness of the supplied grants.
func DescribeSnapshot(revision uint64, commit commitpolicy.Snapshot, read policy.Snapshot) (domain.AuthSnapshot, error) {
	descriptor, _, err := describeSnapshot(revision, commit, read)
	return descriptor, err
}

func describeSnapshot(revision uint64, commit commitpolicy.Snapshot, read policy.Snapshot) (domain.AuthSnapshot, snapshotDigests, error) {
	if revision == 0 || commit.Tenant != read.Tenant || commit.Version != read.Version {
		return domain.AuthSnapshot{}, snapshotDigests{}, controller.ErrAuthorizationUnknown
	}
	commitDigest, err := commitpolicy.SnapshotDigest(commit)
	if err != nil {
		return domain.AuthSnapshot{}, snapshotDigests{}, controller.ErrAuthorizationUnknown
	}
	readDigest, err := policy.SnapshotDigest(read)
	if err != nil {
		return domain.AuthSnapshot{}, snapshotDigests{}, controller.ErrAuthorizationUnknown
	}
	policyDigest := bundleDigest("switchyard.authorization-policy.v1", commitpolicy.PolicyDigestForSchema(commit.Schema), policy.PolicyDigest())
	stateDigest := bundleDigest("switchyard.authorization-state.v1", strconv.FormatUint(revision, 10), policyDigest, commitDigest, readDigest)
	return domain.AuthSnapshot{
		PGRevision: revision, StateDigest: stateDigest, PolicyVersion: commit.Version, PolicyDigest: policyDigest,
	}, snapshotDigests{commit: commitDigest, read: readDigest}, nil
}

// Bundle fields are fixed-order hex digests or unsigned decimal revisions.
func bundleDigest(fields ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(sum[:])
}
