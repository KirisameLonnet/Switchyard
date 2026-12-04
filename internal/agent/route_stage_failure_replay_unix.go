//go:build linux || freebsd

package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/durablefile"
)

const pfActivationFailureJournal = "pf-activation-failure.json"
const pfActivationFailureLimit = 128 << 10

var errPendingPFActivationFailure = errors.New("a signed PF activation failure is awaiting delivery")

func (j *nodeJournal) saveInterruptedPFActivation(permit domain.RouteStagePermit, predecessor domain.SignedRouteStageReceipt,
	key ed25519.PrivateKey, readback func() error,
) error {
	if len(key) != ed25519.PrivateKeySize || permit.ValidAt(time.Now()) {
		return domain.ErrRouteStageReceipt
	}
	signer := domain.NodeRecoverySigner{Scope: permit.Target.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if err := permit.Assignment.VerifyPredecessor(predecessor, signer); err != nil {
		return err
	}
	if err := readback(); err != nil {
		return err
	}
	failure, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{
		SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		FailureCode:    domain.OPNsenseActivationInterrupted,
		FailureSummary: domain.OPNsenseActivationFailureSummary(domain.OPNsenseActivationInterrupted),
	}, key)
	if err != nil {
		return err
	}
	return j.savePendingPFActivationFailure(failure, key)
}

func validPFActivationFailure(proof domain.SignedRouteStageReceipt, scope domain.NodeRecoveryScope, key ed25519.PrivateKey) bool {
	p := proof.Receipt.Permit
	if len(key) != ed25519.PrivateKeySize || p.Target.Scope != scope || p.Target.Platform != "opnsense" ||
		p.Target.Stage != domain.ActivateIngress || p.Assignment.PFContinuation == (domain.PFRouteContinuation{}) {
		return false
	}
	signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	return proof.VerifyFailure(p, signer) == nil
}

func readPendingPFActivationFailure(j *nodeJournal, scope domain.NodeRecoveryScope, key ed25519.PrivateKey) (domain.SignedRouteStageReceipt, bool, error) {
	var proof domain.SignedRouteStageReceipt
	found, err := j.readRecord(pfActivationFailureJournal, pfActivationFailureLimit, &proof)
	if err == nil && found && !validPFActivationFailure(proof, scope, key) {
		return domain.SignedRouteStageReceipt{}, false, ErrJournal
	}
	return proof, found, err
}

// The executor drains this single pending result before starting another
// activation. A concurrent native entry point must not overwrite it.
func (j *nodeJournal) savePendingPFActivationFailure(proof domain.SignedRouteStageReceipt, key ed25519.PrivateKey) error {
	scope := proof.Receipt.Permit.Target.Scope
	if !validPFActivationFailure(proof, scope, key) {
		return ErrJournal
	}
	current, found, err := readPendingPFActivationFailure(j, scope, key)
	if err != nil {
		return err
	}
	if found {
		if current.Signature == proof.Signature {
			return nil
		}
		return errPendingPFActivationFailure
	}
	return j.writeRecord(pfActivationFailureJournal, pfActivationFailureLimit, proof)
}

// PendingPFActivationFailure returns the exact signed bytes for the scoped
// executor to replay. Absence needs no native flock during a normal pass.
func PendingPFActivationFailure(directory string, scope domain.NodeRecoveryScope, key ed25519.PrivateKey) (domain.SignedRouteStageReceipt, bool, error) {
	var empty domain.SignedRouteStageReceipt
	if _, err := os.Lstat(filepath.Join(directory, pfActivationFailureJournal)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return empty, false, nil
		}
		return empty, false, errors.Join(ErrJournal, err)
	}
	j, err := openNodeJournalRaw(directory)
	if err != nil {
		return empty, false, err
	}
	defer j.close()
	return readPendingPFActivationFailure(j, scope, key)
}

// ClearPendingPFActivationFailure deletes only the result acknowledged or
// superseded by the controller, even if a different result was saved since.
func ClearPendingPFActivationFailure(directory string, proof domain.SignedRouteStageReceipt, key ed25519.PrivateKey) error {
	j, err := openNodeJournalRaw(directory)
	if err != nil {
		return err
	}
	defer j.close()
	current, found, err := readPendingPFActivationFailure(j, proof.Receipt.Permit.Target.Scope, key)
	if err != nil || !found || current.Signature != proof.Signature {
		return err
	}
	if err := unix.Unlinkat(j.dir, pfActivationFailureJournal, 0); err != nil {
		return errors.Join(ErrJournal, err)
	}
	if err := durablefile.Sync(j.dir); err != nil {
		return errors.Join(ErrJournal, err)
	}
	return nil
}
