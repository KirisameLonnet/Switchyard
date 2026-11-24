//go:build linux

// Package agent coordinates native operations with node-local durable state.
package agent

import (
	"context"
	"errors"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

var ErrBlockAuthorization = errors.New("live node block authorization did not match the operation")
var ErrBlockState = errors.New("node block state requires reconciliation")

type BlockReceipt struct {
	OperationID string `json:"operationId"`
	PlanHash    string `json:"planHash"`
	Digest      string `json:"observedDigest"`
	Reconciled  bool   `json:"reconciled"`
}

type BlockAuthorizer func(context.Context) (domain.InitialBlockPermit, error)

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
			return BlockReceipt{OperationID: permit.OperationID, PlanHash: planHash, Digest: obs.Digest, Reconciled: true}, nil
		case obs.Installed && obs.Digest != record.BaseDigest:
			if !verifyPermit() {
				return empty, ErrBlockAuthorization
			}
			record.ObservedDigest = obs.Digest
			if err := journal.write(record); err != nil {
				return empty, err
			}
			return BlockReceipt{OperationID: permit.OperationID, PlanHash: planHash, Digest: obs.Digest, Reconciled: true}, nil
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
	return BlockReceipt{OperationID: permit.OperationID, PlanHash: planHash, Digest: record.ObservedDigest}, nil
}
