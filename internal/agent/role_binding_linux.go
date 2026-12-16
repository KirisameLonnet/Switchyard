//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const bindingJournalVersion = "switchyard.node-role-binding-journal.v1"

type bindingJournalRecord struct {
	SchemaVersion string                                `json:"schemaVersion"`
	Permit        domain.RoleBindingPlanPermit          `json:"permit"`
	BaseDigest    string                                `json:"baseDigest"`
	Receipt       *domain.SignedRoleBindingInstallation `json:"receipt,omitempty"`
}

func bindingHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ApplyRoleBinding holds the same node lock as the other native writers.
// It persists preparation before mutation, never clears connection state,
// and signs only exact readback under the same still-current authorization.
// A pending write resumes only against its original live assignment.
func ApplyRoleBinding(ctx context.Context, directory, nftPath string, lease linuxnft.BlockLease,
	authorityID string, signer domain.NodeRecoverySigner, key ed25519.PrivateKey,
	authorize func(context.Context) (domain.RoleBindingAssignment, error),
) (domain.SignedRoleBindingInstallation, error) {
	var empty domain.SignedRoleBindingInstallation
	if ctx == nil || authorize == nil || len(key) != ed25519.PrivateKeySize {
		return empty, domain.ErrRoleBindingInstallation
	}
	public, _, err := domain.NodeRecoveryPublicKey(signer.PublicKey)
	if err != nil || !bytes.Equal(public, key.Public().(ed25519.PublicKey)) {
		return empty, domain.ErrRoleBindingInstallation
	}
	j, err := openNodeJournal(directory)
	if err != nil {
		return empty, err
	}
	defer j.close()
	a, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	p := a.Permit
	plan, err := compiler.VerifyRoleBindingRelease(a.Artifact, p.TenantID, p.ResourceID, p.PlanHash)
	if err != nil || !p.Valid() || bindingHash(a.Artifact) != p.ArtifactDigest || plan.IR.Revision != p.TargetRevision ||
		plan.IR.InputGeneration != p.InputGeneration || p.RecoveryScope() != signer.Scope ||
		lease.TenantID != p.TenantID || lease.NodeID != p.NodeID || lease.Namespace != p.NamespaceID || lease.LeaseID != p.ResourceID {
		return empty, domain.ErrRoleBindingInstallation
	}
	if err := checkAuthorityPosition(authorityID, p.AuthorityEpoch, p.AuthorityGeneration); err != nil {
		return empty, errors.Join(domain.ErrRoleBindingInstallation, err)
	}
	program := plan.NativePlans[0].Program
	expiry, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	if !time.Now().Before(expiry) {
		return empty, domain.ErrRoleBindingInstallation
	}
	if a.Predecessor == nil {
		if p.ExpectedCurrentRevision != 0 {
			return empty, domain.ErrRoleBindingInstallation
		}
	} else {
		raw, _ := json.Marshal(a.Predecessor)
		previous := a.Predecessor.Installation.Permit
		// The predecessor was signed under the authority that installed it. When a
		// different trusted, active authority publishes over it, epoch and
		// generation are that authority's own and are not continued.
		previousAuthority := a.Predecessor.Installation.AuthorityID
		handover := authorityHandover(authorityID, previousAuthority, p.AuthorityEpoch, p.AuthorityGeneration)
		if a.Predecessor.Verify(previousAuthority, signer) != nil || bindingHash(raw) != p.PreviousReceiptSHA256 ||
			previous.ResourceID != p.ResourceID || previous.TargetRevision != p.ExpectedCurrentRevision ||
			previous.NodeFence >= p.NodeFence || !handover && (previous.AuthorityEpoch != p.AuthorityEpoch || previous.AuthorityGeneration != p.AuthorityGeneration) ||
			a.Predecessor.Installation.ObservedDigest != program.ExpectedBaseDigest {
			return empty, domain.ErrRoleBindingInstallation
		}
	}
	name := "role-binding-" + bindingHash([]byte(p.ResourceID)) + ".json"
	var old bindingJournalRecord
	found, err := j.readRecord(name, maxJournalBytes, &old)
	if err != nil {
		return empty, err
	}
	if found && (old.SchemaVersion != bindingJournalVersion || !old.Permit.Valid() || !validJournalDigest(old.BaseDigest)) {
		return empty, ErrJournal
	}
	if old.Receipt != nil && (old.Receipt.Installation.Permit != old.Permit || old.Receipt.Verify(old.Receipt.Installation.AuthorityID, signer) != nil) {
		return empty, ErrJournal
	}
	resuming := found && old.Permit == p
	renewing := found && old.Permit.NodeFence < p.NodeFence && old.Permit.MatchesTarget(p)
	if found && !resuming && !renewing && (old.Receipt == nil || a.Predecessor == nil || *old.Receipt != *a.Predecessor) ||
		!found && a.Predecessor != nil || (resuming || renewing) && old.BaseDigest != program.ExpectedBaseDigest {
		return empty, ErrBlockState
	}
	verify := func() bool {
		current, err := authorize(ctx)
		return err == nil && reflect.DeepEqual(current, a) && time.Now().Before(expiry)
	}
	sign := func(digest string) (domain.SignedRoleBindingInstallation, error) {
		if !verify() {
			return empty, domain.ErrRoleBindingInstallation
		}
		r, err := domain.SignRoleBindingInstallation(domain.RoleBindingInstallation{SchemaVersion: domain.RoleBindingInstallationVersion, AuthorityID: authorityID, Permit: p, ObservedDigest: digest}, key)
		if err != nil || r.Verify(authorityID, signer) != nil {
			return empty, domain.ErrRoleBindingInstallation
		}
		record := bindingJournalRecord{SchemaVersion: bindingJournalVersion, Permit: p, BaseDigest: program.ExpectedBaseDigest, Receipt: &r}
		if err := j.writeRecord(name, maxJournalBytes, record); err != nil {
			return empty, err
		}
		if err := recordAuthorityPosition(authorityID, p.AuthorityEpoch, p.AuthorityGeneration); err != nil {
			return empty, err
		}
		return r, nil
	}
	if resuming || renewing {
		observed, err := linuxnft.ObserveBlock(ctx, nftPath, lease, program)
		if err != nil {
			return empty, errors.Join(ErrBlockState, err)
		}
		if old.Receipt != nil {
			if !observed.Installed || observed.Digest != old.Receipt.Installation.ObservedDigest || !verify() {
				return empty, ErrBlockState
			}
			if renewing {
				return sign(observed.Digest)
			}
			return *old.Receipt, nil
		}
		if observed.Installed {
			return sign(observed.Digest)
		}
		if observed.Digest != program.ExpectedBaseDigest {
			return empty, ErrBlockState
		}
	}
	prepared, err := linuxnft.PrepareBlock(ctx, nftPath, lease, program)
	if err != nil {
		return empty, err
	}
	pending := bindingJournalRecord{SchemaVersion: bindingJournalVersion, Permit: p, BaseDigest: prepared.BaseDigest}
	if err := j.writeRecord(name, maxJournalBytes, pending); err != nil {
		return empty, err
	}
	if !verify() {
		return empty, domain.ErrRoleBindingInstallation
	}
	observed, err := linuxnft.ActivateBlock(ctx, nftPath, lease, program, prepared, expiry)
	if err != nil {
		return empty, errors.Join(ErrBlockState, err)
	}
	return sign(observed.Digest)
}

// ReadRoleBindingReceipt returns durable signing history for replay. It does
// not observe native state and must never be presented as current health.
func ReadRoleBindingReceipt(directory, resource, authority string, signer domain.NodeRecoverySigner) (domain.SignedRoleBindingInstallation, bool, error) {
	var empty domain.SignedRoleBindingInstallation
	if !domain.IsRoleBindingResourceID(resource) {
		return empty, false, ErrJournal
	}
	j, err := openNodeJournal(directory)
	if err != nil {
		return empty, false, err
	}
	defer j.close()
	var record bindingJournalRecord
	found, err := j.readRecord("role-binding-"+bindingHash([]byte(resource))+".json", maxJournalBytes, &record)
	if err != nil || !found {
		return empty, false, err
	}
	if record.SchemaVersion != bindingJournalVersion || !record.Permit.Valid() || record.Permit.ResourceID != resource || !validJournalDigest(record.BaseDigest) {
		return empty, false, ErrJournal
	}
	if record.Receipt == nil {
		return empty, false, nil
	}
	if record.Receipt.Installation.Permit != record.Permit || record.Receipt.Verify(authority, signer) != nil {
		return empty, false, ErrJournal
	}
	return *record.Receipt, true, nil
}
