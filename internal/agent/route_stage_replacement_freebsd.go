//go:build freebsd

package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"

	"switchyard/internal/domain"
)

func archivedOPNsenseStageNative(journal *nodeJournal, stage opnsenseStageActivation) (opnsenseJournalRecord, error) {
	var native opnsenseJournalRecord
	if stage.Proof == nil || !validJournalDigest(stage.NativeDigest) {
		return native, ErrJournal
	}
	file := "opnsense-gateway-history-" + stage.NativeDigest + ".json"
	found, err := journal.readRecord(file, opnsenseJournalLimit, &native)
	if err != nil {
		return native, err
	}
	if !found {
		found, err = journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &native)
	}
	if err != nil || !found || !native.valid() || native.Phase != "verified" || native.Recovery == nil {
		return native, errors.Join(ErrJournal, err)
	}
	digest, err := digestOPNsenseStageValue(native)
	if err != nil || digest != stage.NativeDigest {
		return native, errors.Join(ErrJournal, err)
	}
	sealed, err := finalizedOPNsenseStageActivation(journal, native)
	if err != nil || !sealed {
		return native, errors.Join(ErrJournal, err)
	}
	return native, nil
}

func archiveOPNsenseStageActivation(journal *nodeJournal, stage opnsenseStageActivation) error {
	native, err := archivedOPNsenseStageNative(journal, stage)
	if err != nil {
		return err
	}
	digest, err := stage.Proof.Digest()
	if err != nil {
		return err
	}
	if err := writeStageArchiveLimit(journal, "opnsense-gateway-history-"+stage.NativeDigest+".json", opnsenseJournalLimit, native); err != nil {
		return err
	}
	return writeStageArchive(journal, "opnsense-activation-history-"+digest+".json", stage)
}

func readOPNsenseStagePredecessor(journal *nodeJournal, permit domain.RouteStagePermit, key ed25519.PrivateKey) (opnsenseStageActivation, opnsenseJournalRecord, error) {
	var empty opnsenseStageActivation
	var native opnsenseJournalRecord
	file := "opnsense-activation-history-" + permit.Assignment.PredecessorDigest + ".json"
	var hint opnsenseStageActivation
	found, err := journal.readRecord(file, routeStageJournalLimit, &hint)
	if err != nil {
		return empty, native, err
	}
	if !found {
		present, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &native)
		if err != nil || !present || !native.valid() {
			return empty, native, errors.Join(ErrJournal, err)
		}
		fence := native.StageAssignmentFence
		if fence == 0 {
			fence = 1
		}
		file = opnsenseActivationStageFile(permit.Target.StepID, fence)
	}
	previous, found, err := readOPNsenseStageActivation(journal, file)
	signer := domain.NodeRecoverySigner{Scope: permit.Target.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if err != nil || !found || previous.Proof == nil || previous.SignerPublicKey != signer.PublicKey ||
		verifyNativeStagePredecessor(journal, permit.Assignment, *previous.Proof, key) != nil {
		return empty, native, errors.Join(ErrJournal, err)
	}
	native, err = archivedOPNsenseStageNative(journal, previous)
	if err != nil {
		return empty, native, err
	}
	if err := archiveOPNsenseStageActivation(journal, previous); err != nil {
		return empty, native, err
	}
	return previous, native, nil
}
