//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

// ObserveRoleBinding measures an already signed installation under the
// native execution lock. A historical, expired permit is never reactivated.
// An attachment/version/read failure is signed unknown; a valid differing
// chain is signed conflicted. This operation never writes native rules.
func ObserveRoleBinding(ctx context.Context, directory, nft string, lease linuxnft.BlockLease, proof domain.SignedRoleBindingInstallation,
	artifact []byte, authority string, signer domain.NodeRecoverySigner, key ed25519.PrivateKey,
) (domain.SignedRoleBindingObservation, error) {
	var empty domain.SignedRoleBindingObservation
	public, _, err := domain.NodeRecoveryPublicKey(signer.PublicKey)
	if ctx == nil || err != nil || len(key) != ed25519.PrivateKeySize || !bytes.Equal(public, key.Public().(ed25519.PublicKey)) || proof.Verify(authority, signer) != nil {
		return empty, domain.ErrRoleBindingInstallation
	}
	p := proof.Installation.Permit
	plan, err := compiler.VerifyRoleBindingRelease(artifact, p.TenantID, p.ResourceID, p.PlanHash)
	if err != nil || bindingHash(artifact) != p.ArtifactDigest || plan.IR.Revision != p.TargetRevision || plan.IR.InputGeneration != p.InputGeneration ||
		lease.TenantID != p.TenantID || lease.NodeID != p.NodeID || lease.Namespace != p.NamespaceID || lease.LeaseID != p.ResourceID {
		return empty, domain.ErrRoleBindingInstallation
	}
	j, err := openNodeJournal(directory)
	if err != nil {
		return empty, err
	}
	defer j.close()
	var record bindingJournalRecord
	found, err := j.readRecord("role-binding-"+bindingHash([]byte(p.ResourceID))+".json", maxJournalBytes, &record)
	if err != nil || !found || record.SchemaVersion != bindingJournalVersion || record.Permit != p || record.Receipt == nil || *record.Receipt != proof || record.BaseDigest != plan.NativePlans[0].Program.ExpectedBaseDigest {
		return empty, ErrBlockState
	}
	sample := domain.RoleBindingObservation{SchemaVersion: domain.RoleBindingObservationVersion, Installation: proof, State: domain.RoleBindingNativeUnknown}
	observed, err := linuxnft.ObserveBlock(ctx, nft, lease, plan.NativePlans[0].Program)
	if err == nil {
		sample.NativeDigest = observed.Digest
		if observed.Installed && observed.Digest == proof.Installation.ObservedDigest {
			sample.State = domain.RoleBindingNativeMatched
		} else {
			sample.State = domain.RoleBindingNativeConflicted
		}
	}
	sample.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return domain.SignRoleBindingObservation(sample, key)
}
