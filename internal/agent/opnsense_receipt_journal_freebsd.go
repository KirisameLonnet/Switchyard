//go:build freebsd

package agent

import (
	"reflect"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

const opnsenseReceiptJournalFile = "opnsense-receipt.json"
const opnsenseReceiptJournalLimit = 16 << 10

// PersistOPNsenseReceipt binds the report to the verified local checkpoint
// before sending it. The native execution lock guards both records.
func PersistOPNsenseReceipt(receipt domain.SignedOPNsenseInstallation) error {
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return err
	}
	defer journal.close()
	row, err := opnsenseCheckpointForReceipt(journal)
	if err != nil || !row.matchesReceipt(receipt) {
		return ErrOPNsenseNode
	}
	expiry, err := time.Parse(time.RFC3339, row.Permit.ExpiresAt)
	if err != nil || !time.Now().Before(expiry) {
		return ErrOPNsenseDeadline
	}
	return journal.writeRecord(opnsenseReceiptJournalFile, opnsenseReceiptJournalLimit, receipt)
}

// ReadOPNsenseReceipt returns an authenticated caller's candidate for exact
// retry. An older operation is ignored after a newer checkpoint supersedes it.
func ReadOPNsenseReceipt() (domain.SignedOPNsenseInstallation, bool, error) {
	var empty domain.SignedOPNsenseInstallation
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, false, err
	}
	defer journal.close()
	var receipt domain.SignedOPNsenseInstallation
	found, err := journal.readRecord(opnsenseReceiptJournalFile, opnsenseReceiptJournalLimit, &receipt)
	if err != nil || !found {
		return empty, false, err
	}
	row, err := opnsenseCheckpointForReceipt(journal)
	if err != nil {
		return empty, false, err
	}
	old := receipt.Installation.Permit
	if old.NodeRecoveryScope == row.Permit.NodeRecoveryScope && old.NodeFence < row.Permit.NodeFence {
		return empty, false, nil
	}
	if !row.matchesReceipt(receipt) {
		return empty, false, ErrOPNsenseNode
	}
	return receipt, true, nil
}

type opnsenseReceiptCheckpoint struct {
	Permit domain.OPNsensePlanPermit
	Result *OPNsenseInstallResult
}

func opnsenseCheckpointForReceipt(journal *nodeJournal) (opnsenseReceiptCheckpoint, error) {
	policy, err := readOPNsensePolicy(journal)
	if err != nil {
		return opnsenseReceiptCheckpoint{}, err
	}
	if policy.Phase != "" && policy.Phase != "restored" {
		if policy.Phase != "verified" || policy.Result == nil {
			return opnsenseReceiptCheckpoint{}, ErrOPNsenseNode
		}
		return opnsenseReceiptCheckpoint{Permit: policy.Permit, Result: policy.Result}, nil
	}
	var row opnsenseJournalRecord
	found, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &row)
	if err != nil || !found || !row.valid() || row.Phase != "verified" || row.Result == nil {
		return opnsenseReceiptCheckpoint{}, ErrOPNsenseNode
	}
	return opnsenseReceiptCheckpoint{Permit: row.Permit, Result: row.Result}, nil
}

func (r opnsenseReceiptCheckpoint) matchesReceipt(receipt domain.SignedOPNsenseInstallation) bool {
	i := receipt.Installation
	return r.Result != nil && i.SchemaVersion == domain.OPNsenseReceiptVersion && i.AuthorityID != "" && receipt.Signature != "" &&
		reflect.DeepEqual(r.Permit, i.Permit) && r.Result.RulesDigest == i.RulesDigest && r.Result.Management == i.ManagementDigest
}
