//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

type openWrtPFRetirementJournal struct {
	Permit domain.PFScopeRetirementPeerPermit          `json:"permit"`
	Result *domain.SignedPFScopeRetirementPeerReadback `json:"result,omitempty"`
}

func matchOpenWrtRetirementPredecessor(old openWrtPolicyRecord, proof *domain.PFScopeRetirementSuccessor) (openwrt.FW4RoutedInstallationObservation, bool) {
	if proof == nil || old.Stage == nil || old.Stage.Proof == nil {
		return openwrt.FW4RoutedInstallationObservation{}, false
	}
	oldDigest, err := old.Stage.Proof.Digest()
	if err != nil || proof.Withdrawal.Readback.Permit.ActivationDigest != oldDigest {
		return openwrt.FW4RoutedInstallationObservation{}, false
	}
	w := proof.Withdrawal.Readback
	return openwrt.FW4RoutedInstallationObservation{DefinitionsDigest: w.DefinitionsDigest, ForwardDigest: w.ForwardDigest,
		ClassifierDigest: w.ClassifierDigest, ForwardJumpDigest: w.ForwardJumpDigest, ClassifierJumpDigest: w.ClassifierJumpDigest}, true
}

func verifyOpenWrtRetirementPredecessor(ctx context.Context, old openWrtPolicyRecord, proof *domain.PFScopeRetirementSuccessor, signer domain.NodeRecoverySigner) error {
	expected, ok := matchOpenWrtRetirementPredecessor(old, proof)
	if !ok || proof.Verify(proof.WorkID, signer.Scope, *old.Stage.Proof, signer) != nil {
		return domain.ErrRouteStageReceipt
	}
	programs, err := compiler.ProjectOpenWrtPFRetirement(old.Plan, proof.Peer)
	if err != nil {
		return err
	}
	seen, err := openwrt.ObserveOpenWrtPFRetirement(ctx, programs)
	if err != nil || seen != expected {
		return errors.Join(openwrt.ErrFW4RoutedReadback, err)
	}
	return nil
}

// ExecuteOpenWrtPFRetirement verifies the current node's signed installation
// under the ordinary OpenWrt policy lock before acting on its retirement
// permit. The two stages use separate journal files so a later withdrawal
// cannot discard the protection predecessor.
func ExecuteOpenWrtPFRetirement(ctx context.Context, management openwrt.ManagementPath, activation domain.RouteStagePermit,
	permit domain.PFScopeRetirementPeerPermit, peer domain.PFScopeRetirementPeer, key ed25519.PrivateKey,
	authorize func(context.Context, domain.PFScopeRetirementPeerPermit) error,
) (domain.SignedPFScopeRetirementPeerReadback, error) {
	var empty domain.SignedPFScopeRetirementPeerReadback
	if ctx == nil || authorize == nil || len(key) != ed25519.PrivateKeySize || !permit.ValidAt(time.Now()) ||
		!validOpenWrtStagePermit(activation, domain.ActivateIngress) || peer.Scope != activation.Target.Scope || peer.Scope != permit.Peer ||
		permit.PeerFence != activation.Assignment.Fence || permit.AuthorityID != activation.Assignment.AuthorityID ||
		permit.Epoch != activation.Assignment.Epoch || permit.Generation != activation.Assignment.AuthorityGeneration {
		return empty, domain.ErrRouteStagePermit
	}
	journal, err := openRouteNodeJournal(openWrtFW4JournalDir, activation.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	record, err := readOpenWrtPolicyRecord(journal)
	if err != nil || record.Phase != "verified" || record.Result == nil || record.Stage == nil || record.Stage.Proof == nil ||
		!record.Stage.Permit.Equal(activation) {
		return empty, errors.Join(ErrJournal, err)
	}
	signer := domain.NodeRecoverySigner{Scope: permit.Peer, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	proof := *record.Stage.Proof
	digest, err := proof.Digest()
	if err != nil || digest != permit.ActivationDigest || proof.Verify(activation, signer) != nil {
		return empty, domain.ErrRouteStagePermit
	}
	programs, err := compiler.ProjectOpenWrtPFRetirement(record.Plan, peer)
	if err != nil {
		return empty, err
	}
	if _, err := verifyOpenWrtPolicyManagement(ctx, management, record.Plan.Preparation, record.Management); err != nil {
		return empty, err
	}
	before := record.Result.Rules
	baseFile, err := routedDigest(permit.WorkID)
	if err != nil {
		return empty, err
	}
	prefix := "pf-retirement-" + baseFile + "-"
	phaseFile := prefix + string(permit.Phase) + ".json"
	wanted := peer.ProtectionDigest
	withdraw := permit.Phase == domain.PFScopeRetirementWithdraw
	if withdraw {
		wanted = peer.WithdrawalDigest
		var prior openWrtPFRetirementJournal
		found, err := journal.readRecord(prefix+string(domain.PFScopeRetirementProtect)+".json", routeStageJournalLimit, &prior)
		if err != nil || !found || prior.Result == nil || prior.Result.Verify(prior.Permit, signer) != nil ||
			prior.Permit.Phase != domain.PFScopeRetirementProtect || prior.Permit.WorkID != permit.WorkID ||
			prior.Permit.ActivationDigest != permit.ActivationDigest || prior.Permit.ProgramDigest != peer.ProtectionDigest {
			return empty, errors.Join(ErrJournal, err)
		}
		priorDigest, err := routedDigest(*prior.Result)
		if err != nil || priorDigest != permit.ProtectionDigest {
			return empty, domain.ErrRouteStagePermit
		}
		r := prior.Result.Readback
		before = openwrt.FW4RoutedInstallationObservation{DefinitionsDigest: r.DefinitionsDigest, ForwardDigest: r.ForwardDigest,
			ClassifierDigest: r.ClassifierDigest, ForwardJumpDigest: r.ForwardJumpDigest, ClassifierJumpDigest: r.ClassifierJumpDigest}
	}
	if permit.ProgramDigest != wanted {
		return empty, domain.ErrRouteStagePermit
	}
	check := func() error {
		if !permit.ValidAt(time.Now()) {
			return domain.ErrRouteStagePermit
		}
		return authorize(ctx, permit)
	}
	if err := check(); err != nil {
		return empty, err
	}
	var state openWrtPFRetirementJournal
	found, err := journal.readRecord(phaseFile, routeStageJournalLimit, &state)
	if err != nil || found && state.Result != nil && state.Result.Verify(state.Permit, signer) != nil {
		return empty, errors.Join(ErrJournal, err)
	}
	if found {
		prior := state.Permit
		prior.IssuedAt, prior.ExpiresAt = permit.IssuedAt, permit.ExpiresAt
		if prior != permit {
			return empty, ErrJournal
		}
	}
	if !found {
		if err := journal.writeRecord(phaseFile, routeStageJournalLimit, openWrtPFRetirementJournal{Permit: permit}); err != nil {
			return empty, err
		}
	}
	measured, err := openwrt.ApplyPFScopeRetirement(ctx, programs, before, withdraw, wanted, check)
	if err != nil {
		return empty, err
	}
	if _, err := verifyOpenWrtPolicyManagement(ctx, management, record.Plan.Preparation, record.Management); err != nil {
		return empty, err
	}
	if state.Result != nil && state.Permit == permit {
		return *state.Result, nil
	}
	result, err := domain.SignPFScopeRetirementPeerReadback(domain.PFScopeRetirementPeerReadback{Permit: permit,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), DefinitionsDigest: measured.DefinitionsDigest, ForwardDigest: measured.ForwardDigest,
		ClassifierDigest: measured.ClassifierDigest, ForwardJumpDigest: measured.ForwardJumpDigest, ClassifierJumpDigest: measured.ClassifierJumpDigest}, key)
	if err != nil {
		return empty, err
	}
	if err := journal.writeRecord(phaseFile, routeStageJournalLimit, openWrtPFRetirementJournal{Permit: permit, Result: &result}); err != nil {
		return empty, err
	}
	return result, nil
}
