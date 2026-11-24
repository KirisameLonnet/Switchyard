//go:build linux

// Package agent coordinates native operations with node-local durable state.
package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

var ErrBlockAuthorization = errors.New("live node block authorization did not match the operation")
var ErrBlockState = errors.New("node block state requires reconciliation")

type BlockReceipt struct {
	OperationID    string `json:"operationId"`
	PlanHash       string `json:"planHash"`
	Digest         string `json:"observedDigest"`
	Reconciled     bool   `json:"reconciled"`
	WorkID         string `json:"workId,omitempty"`
	TargetRevision uint64 `json:"targetRevision,omitempty"`
}

type BlockAuthorizer func(context.Context) (domain.InitialBlockPermit, error)

type BlockWatermark struct {
	Permit           domain.InitialBlockPermit `json:"permit"`
	CheckpointDigest string                    `json:"checkpointSha256"`
	ObservedDigest   string                    `json:"observedDigest"`
}

// InspectInitialBlock corroborates a confirmed local record against sealed
// authority state and current native rules under the same lock as activation.
func InspectInitialBlock(ctx context.Context, directory, nftPath string, lease linuxnft.BlockLease, program domain.LinuxBlockProgram,
	planHash string, assignment func(context.Context) (domain.SealedBlockAssignment, error),
) (BlockWatermark, error) {
	empty := BlockWatermark{}
	if assignment == nil {
		return empty, ErrBlockState
	}
	journal, err := openBlockJournal(directory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	expected, err := assignment(ctx)
	if err != nil {
		return empty, err
	}
	record, err := observeConfirmedBlock(ctx, journal, nftPath, lease, program, planHash, expected.Permit)
	if err != nil {
		return empty, err
	}
	latest, err := assignment(ctx)
	if err != nil || latest.Permit != expected.Permit || !validJournalDigest(expected.CheckpointDigest) || latest.CheckpointDigest != expected.CheckpointDigest {
		return empty, errors.Join(ErrBlockState, err)
	}
	return BlockWatermark{Permit: expected.Permit, CheckpointDigest: expected.CheckpointDigest, ObservedDigest: record.ObservedDigest}, nil
}

// StageInitialBlockTakeover raises the local fence under the same lock held
// by a native writer. It acknowledges only the known installed native state.
func StageInitialBlockTakeover(ctx context.Context, directory, nftPath string, lease linuxnft.BlockLease, program domain.LinuxBlockProgram,
	expected domain.NodeTakeoverChallenge, readChallenge func(context.Context) (domain.NodeTakeoverChallenge, error),
	key ed25519.PrivateKey) (domain.SignedNodeTakeover, error) {
	empty := domain.SignedNodeTakeover{}
	if readChallenge == nil || expected.Validate() != nil {
		return empty, domain.ErrNodeRecoveryProof
	}
	journal, err := openBlockJournal(directory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	current, err := readChallenge(ctx)
	if err != nil || current != expected {
		return empty, domain.ErrNodeRecoveryProof
	}
	permit := current.Source.Challenge.Permit
	record, err := observeConfirmedBlock(ctx, journal, nftPath, lease, program, permit.PlanHash, permit)
	if err != nil || record.ObservedDigest != current.Source.ObservedDigest {
		return empty, errors.Join(ErrBlockState, err)
	}
	fresh, err := readChallenge(ctx)
	if err != nil || fresh != current {
		return empty, domain.ErrNodeRecoveryProof
	}
	receipt, err := domain.SignNodeTakeover(domain.NodeTakeoverMeasurement{Challenge: fresh, ObservedDigest: record.ObservedDigest}, key)
	if err != nil {
		return empty, err
	}
	if record.Takeover != nil {
		if *record.Takeover != receipt {
			return empty, domain.ErrNodeRecoveryProof
		}
		return receipt, nil
	}
	record.Takeover = &receipt
	if err := journal.write(record); err != nil {
		return empty, err
	}
	return receipt, nil
}

func observeConfirmedBlock(ctx context.Context, journal *blockJournal, nftPath string, lease linuxnft.BlockLease,
	program domain.LinuxBlockProgram, planHash string, permit domain.InitialBlockPermit) (blockJournalRecord, error) {
	empty := blockJournalRecord{}
	record, found, err := journal.read()
	if err != nil || !found || record.Permit != permit || record.ObservedDigest == "" ||
		record.BaseDigest != program.ExpectedBaseDigest || permit.TenantID != lease.TenantID || permit.NodeID != lease.NodeID ||
		permit.NamespaceID != lease.Namespace || permit.LeaseID != lease.LeaseID || permit.PlanHash != planHash {
		return empty, ErrBlockState
	}
	observed, err := linuxnft.ObserveBlock(ctx, nftPath, lease, program)
	if err != nil || !observed.Installed || observed.Digest != record.ObservedDigest {
		return empty, errors.Join(ErrBlockState, err)
	}
	return record, nil
}

// ApplyInitialBlock performs the first native block operation under an
// exclusive node journal lock. Its receipt describes live native readback.
func ApplyInitialBlock(ctx context.Context, directory, nftPath string, lease linuxnft.BlockLease, program domain.LinuxBlockProgram,
	planHash string, authorize BlockAuthorizer,
) (BlockReceipt, error) {
	empty := BlockReceipt{}
	if authorize == nil {
		return empty, ErrBlockAuthorization
	}
	journal, err := openBlockJournal(directory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	permit, err := authorize(ctx)
	if err != nil {
		return empty, errors.Join(ErrBlockAuthorization, err)
	}
	if permit.TenantID != lease.TenantID || permit.NodeID != lease.NodeID ||
		permit.NamespaceID != lease.Namespace || permit.LeaseID != lease.LeaseID || permit.PlanHash != planHash {
		return empty, ErrBlockAuthorization
	}
	expiry, err := time.Parse(time.RFC3339, permit.ExpiresAt)
	if err != nil || !time.Now().Before(expiry) {
		return empty, ErrBlockAuthorization
	}
	record, found, err := journal.read()
	if err != nil || found && (record.Permit != permit || record.BaseDigest != program.ExpectedBaseDigest) {
		return empty, ErrBlockState
	}
	if record.Takeover != nil && permit.Epoch != record.Takeover.Measurement.Challenge.NextEpoch {
		return empty, ErrBlockAuthorization
	}
	verifyPermit := func() bool {
		current, err := authorize(ctx)
		return err == nil && current == permit
	}
	if found {
		obs, err := linuxnft.ObserveBlock(ctx, nftPath, lease, program)
		if err != nil {
			return empty, errors.Join(ErrBlockState, err)
		}
		switch {
		case record.ObservedDigest != "":
			if !obs.Installed || obs.Digest != record.ObservedDigest || !verifyPermit() {
				return empty, ErrBlockState
			}
			return blockReceipt(permit, obs.Digest, true), nil
		case obs.Installed && obs.Digest != record.BaseDigest:
			if !verifyPermit() {
				return empty, ErrBlockAuthorization
			}
			record.ObservedDigest = obs.Digest
			if err := journal.write(record); err != nil {
				return empty, err
			}
			return blockReceipt(permit, obs.Digest, true), nil
		case obs.Digest != record.BaseDigest:
			return empty, ErrBlockState
		}
	}
	prepared, err := linuxnft.PrepareBlock(ctx, nftPath, lease, program)
	if err != nil {
		return empty, err
	}
	record = blockJournalRecord{Schema: blockJournalSchema, Permit: permit, BaseDigest: prepared.BaseDigest}
	// If the process exits after this fsync, the next invocation compares
	// the original and desired native states before deciding how to proceed.
	if err := journal.write(record); err != nil {
		return empty, err
	}
	if !verifyPermit() {
		return empty, ErrBlockAuthorization
	}
	obs, err := linuxnft.ActivateBlock(ctx, nftPath, lease, program, prepared, expiry)
	if err != nil {
		return empty, errors.Join(ErrBlockState, err)
	}
	if !verifyPermit() {
		return empty, ErrBlockAuthorization
	}
	record.ObservedDigest = obs.Digest
	if err := journal.write(record); err != nil {
		return empty, err
	}
	return blockReceipt(permit, record.ObservedDigest, false), nil
}

func blockReceipt(permit domain.InitialBlockPermit, digest string, reconciled bool) BlockReceipt {
	return BlockReceipt{OperationID: permit.OperationID, PlanHash: permit.PlanHash, Digest: digest, Reconciled: reconciled,
		WorkID: permit.ReleaseWorkID, TargetRevision: permit.TargetRevision}
}
