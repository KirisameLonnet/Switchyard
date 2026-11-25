//go:build linux

package agent

import (
	"reflect"
	"time"

	"switchyard/internal/domain"
)

const routedReceiptJournalFile = "routed-receipt.json"

// PersistRoutedReceipt records the signed result before sending it to the
// control plane. The journal lock serializes this check with native changes.
func (e RoutedExecutor) PersistRoutedReceipt(receipt domain.SignedRoutedInstallation) error {
	journal, err := openBlockJournal(e.JournalDirectory)
	if err != nil {
		return err
	}
	defer journal.close()
	record, err := e.routedJournalForReceipt(journal)
	if err != nil || record.ClassifierDigest == "" || !record.matchesReceipt(receipt) {
		return ErrRoutedState
	}
	expires, err := time.Parse(time.RFC3339, record.Permit.ExpiresAt)
	if err != nil || !time.Now().Before(expires) {
		return ErrRoutedAuthorization
	}
	var previous domain.SignedRoutedInstallation
	found, err := journal.readRecord(routedReceiptJournalFile, maxJournalBytes, &previous)
	if err != nil {
		return err
	}
	if found && reflect.DeepEqual(previous, receipt) {
		return nil
	}
	return journal.writeRecord(routedReceiptJournalFile, maxJournalBytes, receipt)
}

// ReadRoutedReceipt returns the persisted observation for the local native
// confirmation. The caller verifies its signature and the receiver enforces
// historical replay rules when the permit has expired.
func (e RoutedExecutor) ReadRoutedReceipt() (domain.SignedRoutedInstallation, bool, error) {
	var empty domain.SignedRoutedInstallation
	journal, err := openBlockJournal(e.JournalDirectory)
	if err != nil {
		return empty, false, err
	}
	defer journal.close()
	var receipt domain.SignedRoutedInstallation
	found, err := journal.readRecord(routedReceiptJournalFile, maxJournalBytes, &receipt)
	if err != nil || !found {
		return empty, false, err
	}
	record, err := e.routedJournalForReceipt(journal)
	if err != nil {
		return empty, false, err
	}
	permit := receipt.Installation.Permit
	if permit.RecoveryScope() == record.Permit.RecoveryScope() && permit.NodeFence < record.Permit.NodeFence {
		return empty, false, nil
	}
	if record.ClassifierDigest == "" || !record.matchesReceipt(receipt) {
		return empty, false, ErrRoutedState
	}
	return receipt, true, nil
}

func (e RoutedExecutor) routedJournalForReceipt(journal *blockJournal) (routedJournalRecord, error) {
	var record routedJournalRecord
	found, err := journal.readRecord(routedJournalFile, maxRoutedJournalBytes, &record)
	binding, bindingErr := routedDigest(e)
	if err != nil || !found || bindingErr != nil || !record.valid() || record.BindingDigest != binding {
		return routedJournalRecord{}, ErrRoutedState
	}
	return record, nil
}

func (r routedJournalRecord) matchesReceipt(receipt domain.SignedRoutedInstallation) bool {
	i := receipt.Installation
	return i.SchemaVersion == domain.RoutedReceiptVersion && i.AuthorityID != "" && receipt.Signature != "" &&
		reflect.DeepEqual(r.Permit, i.Permit) && r.GuardDigest == i.GuardDigest && r.ClassifierDigest == i.ClassifierDigest && r.RouteDigest == i.RouteDigest
}
