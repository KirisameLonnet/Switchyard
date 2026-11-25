//go:build linux

package agent

import "switchyard/internal/domain"

const blockJournalSchema = "switchyard.node-block-journal.v1"
const blockJournalName = "initial-block.json"
const maxJournalBytes = 16 << 10

type blockJournalRecord struct {
	Schema         string                     `json:"schemaVersion"`
	Permit         domain.InitialBlockPermit  `json:"permit"`
	BaseDigest     string                     `json:"baseDigest"`
	ObservedDigest string                     `json:"observedDigest,omitempty"`
	Takeover       *domain.SignedNodeTakeover `json:"takeover,omitempty"`
}

func (j *nodeJournal) read() (blockJournalRecord, bool, error) {
	var out blockJournalRecord
	found, err := j.readRecord(blockJournalName, maxJournalBytes, &out)
	if err == nil && found && !out.valid() {
		return blockJournalRecord{}, false, ErrJournal
	}
	return out, found, err
}

func (j *nodeJournal) write(record blockJournalRecord) error {
	if !record.valid() {
		return ErrJournal
	}
	return j.writeRecord(blockJournalName, maxJournalBytes, record)
}

func (r blockJournalRecord) valid() bool {
	if r.Schema != blockJournalSchema || r.Permit.OperationID == "" || !validJournalDigest(r.Permit.PlanHash) ||
		!validJournalDigest(r.BaseDigest) || r.ObservedDigest != "" && !validJournalDigest(r.ObservedDigest) {
		return false
	}
	if r.Takeover == nil {
		return true
	}
	measurement := r.Takeover.Measurement
	return r.ObservedDigest != "" && measurement.ObservedDigest == r.ObservedDigest &&
		measurement.Challenge.Source.ObservedDigest == r.ObservedDigest &&
		measurement.Challenge.Source.Challenge.Permit == r.Permit && measurement.Challenge.Validate() == nil
}
