//go:build freebsd

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func observePreparedPFGuard(ctx context.Context, record opnsensePolicyRecord) (string, bool, error) {
	guard := record.Stage.Guard
	if guard != nil && (guard.Observed == "" || guard.Change.Action == "protect") {
		digest, err := opnsense.ObserveMeshPolicyProtection(ctx, record.Preparation)
		if err == nil {
			if guard.Observed == "" || digest == guard.Observed {
				return digest, true, nil
			}
			return "", true, ErrOPNsenseNode
		}
		if guard.Observed != "" {
			return "", true, err
		}
	}
	digest, err := opnsense.ObserveMeshPolicyForwarding(ctx, record.Preparation)
	if err != nil || digest != record.Result.RulesDigest {
		return "", false, errors.Join(ErrOPNsenseNode, err)
	}
	return digest, false, nil
}

func observePreparedPFGuardReceipt(ctx context.Context, journal *nodeJournal, record opnsensePolicyRecord, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageGuardObservation, error) {
	var empty domain.SignedRouteStageGuardObservation
	proof := *record.Stage.Activation
	pin, ok := permit.LocalProtectionPin()
	if !ok || !stagedPFSignedReceipt(proof, permit, key) {
		return empty, domain.ErrRouteStagePermit
	}
	hold, found, err := readOnlyStageJournal(journal, routeStageJournalFile("route-protect-", pin.Identity.StepID, pin.AssignmentFence), permit.Target.Scope, key)
	if err != nil || !found || !routeStageReceiptMatchesPin(hold.Proof, permit.Assignment, pin) {
		return empty, errors.Join(ErrJournal, err)
	}
	at, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	raw, err := authorize(ctx, proof)
	if err != nil {
		return empty, err
	}
	if _, err := verifyPreparedPFProjection(raw, permit, record, at); err != nil {
		return empty, err
	}
	native, _, err := observePreparedPFGuard(ctx, record)
	if err != nil {
		return empty, err
	}
	current, err := authorize(ctx, proof)
	if err != nil || !bytes.Equal(raw, current) {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	digest, err := proof.Digest()
	sample := domain.RouteStageGuardObservation{SchemaVersion: domain.RouteStageGuardObservationVersion,
		Protection: pin.Identity, ProtectionDigest: pin.ReceiptDigest, Activation: permit.Target, ActivationOperationID: permit.OperationID,
		ActivationDigest: digest, ForwardingDigest: native, ClassificationDigest: record.Preparation.Digest(),
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if err != nil || !sample.Matches(hold.Proof, proof, pin) {
		return empty, domain.ErrRouteStageObservation
	}
	return domain.SignRouteStageGuardObservation(sample, key)
}

func changePreparedPFGuard(ctx context.Context, journal *nodeJournal, record opnsensePolicyRecord, management opnsense.ManagementPath,
	permit domain.RouteStagePermit, key ed25519.PrivateKey, action string, authorize OPNsenseGuardChangeAuthorizer,
) (string, error) {
	if record.Preparation.Removal != nil {
		return "", domain.ErrRouteStagePermit
	}
	proof := *record.Stage.Activation
	if !stagedPFSignedReceipt(proof, permit, key) {
		return "", domain.ErrRouteStagePermit
	}
	target := action == "protect"
	outcome := "resumed"
	if target {
		outcome = "dependency-held"
	}
	guard := record.Stage.Guard
	if guard != nil && guard.Change.Action == action && guard.Observed != "" {
		_, held, err := observePreparedPFGuard(ctx, record)
		if err != nil || held != target {
			return "", errors.Join(ErrOPNsenseNode, err)
		}
		return outcome, nil
	}
	change, raw, err := authorize(ctx, proof, nil)
	if err != nil {
		return "", err
	}
	if !change.Matches(proof) || !change.ValidAt(time.Now()) || change.Action != action ||
		guard != nil && (guard.Change.Fence > change.Fence || guard.Change.Fence == change.Fence && guard.Change != change ||
			guard.Observed == "" && guard.Change.Action != action) {
		return "", domain.ErrRouteStagePermit
	}
	at, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	artifact, err := verifyPreparedPFProjection(raw, permit, record, at)
	if err != nil {
		return "", err
	}
	verify := func() error {
		current, projection, err := authorize(ctx, proof, &change)
		if err != nil || current != change || !bytes.Equal(raw, projection) || !change.ValidAt(time.Now()) {
			return errors.Join(domain.ErrRouteStagePermit, err)
		}
		return nil
	}
	p := record.Preparation
	devices := opnsenseStagedPolicyDevices(p)
	checkManagement := func() error {
		path, err := opnsense.ObserveManagementPath(ctx, management, devices)
		if err != nil || path != record.Management {
			return errors.Join(opnsense.ErrManagementPath, err)
		}
		return nil
	}
	if guard == nil || guard.Observed != "" {
		_, held, err := observePreparedPFGuard(ctx, record)
		if err != nil || held == target {
			return "", errors.Join(ErrOPNsenseNode, err)
		}
	}
	if !target {
		if err := verifyPreparedPFPaths(ctx, artifact.OPNsense); err != nil {
			return "", err
		}
	}
	if err := errors.Join(checkManagement(), verify()); err != nil {
		return "", err
	}
	record.Stage.Guard = &preparedPFGuard{Change: change}
	if err := record.save(journal); err != nil {
		return "", err
	}
	err = func() error {
		if err := opnsense.WritePolicy(ctx, journal.lock, p, target, verify); err != nil {
			return err
		}
		if target {
			if err := opnsense.KillMeshPolicyStates(ctx, p.Program, p.MeshLocal); err != nil {
				return err
			}
		} else if err := verifyPreparedPFPaths(ctx, artifact.OPNsense); err != nil {
			return err
		}
		digest, held, err := observePreparedPFGuard(ctx, record)
		if err != nil || held != target {
			return errors.Join(ErrOPNsenseNode, err)
		}
		if err := errors.Join(checkManagement(), verify()); err != nil {
			return err
		}
		record.Stage.Guard.Observed = digest
		return record.save(journal)
	}()
	if err != nil {
		if !target {
			record.Stage.Guard.Observed = ""
			recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
			defer stop()
			err = errors.Join(err, restoreStagedPFGuard(recovery, journal, record))
		}
		return "", err
	}
	return outcome, nil
}

func restoreStagedPFGuard(ctx context.Context, journal *nodeJournal, record opnsensePolicyRecord) error {
	p := record.Preparation
	if err := opnsense.WritePolicy(ctx, journal.lock, p, true, ctx.Err); err != nil {
		return err
	}
	if err := opnsense.KillMeshPolicyStates(ctx, p.Program, p.MeshLocal); err != nil {
		return err
	}
	if _, err := opnsense.ObserveMeshPolicyProtection(ctx, p); err != nil {
		return err
	}
	record.Stage.Guard.Recovered = true
	return record.save(journal)
}
