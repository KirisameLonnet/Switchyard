//go:build linux || freebsd

package agent

import (
	"bytes"
	"encoding/json"
)

func writeStageArchive(journal *nodeJournal, file string, value any) error {
	return writeStageArchiveLimit(journal, file, routeStageJournalLimit, value)
}

func writeStageArchiveLimit(journal *nodeJournal, file string, limit int, value any) error {
	var previous json.RawMessage
	found, err := journal.readRecord(file, int64(limit), &previous)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if found {
		var compact bytes.Buffer
		if json.Compact(&compact, previous) != nil || !bytes.Equal(compact.Bytes(), encoded) {
			return ErrJournal
		}
		return nil
	}
	return journal.writeRecord(file, limit, value)
}
