//go:build linux

package agent

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

var ErrJournal = errors.New("node block journal is unavailable")
var ErrJournalBusy = errors.New("node block journal is locked by another operation")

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

type blockJournal struct {
	dir  int
	lock *os.File
}

func openBlockJournal(path string) (*blockJournal, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrJournal
	}
	dir, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrJournal
	}
	var info unix.Stat_t
	if unix.Fstat(dir, &info) != nil || info.Uid != uint32(os.Geteuid()) || info.Mode&0077 != 0 {
		unix.Close(dir)
		return nil, ErrJournal
	}
	lock, err := openPrivateFile(dir, ".lock", unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		unix.Close(dir)
		return nil, ErrJournal
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		unix.Close(dir)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrJournalBusy
		}
		return nil, ErrJournal
	}
	return &blockJournal{dir: dir, lock: lock}, nil
}

func openPrivateFile(dir int, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(dir, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Uid != uint32(os.Geteuid()) || info.Nlink != 1 ||
		info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0077 != 0 {
		unix.Close(fd)
		return nil, ErrJournal
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (j *blockJournal) close() {
	j.lock.Close()
	unix.Close(j.dir)
}

func (j *blockJournal) read() (blockJournalRecord, bool, error) {
	var out blockJournalRecord
	found, err := j.readRecord(blockJournalName, maxJournalBytes, &out)
	if err == nil && found && !out.valid() {
		return blockJournalRecord{}, false, ErrJournal
	}
	return out, found, err
}

func (j *blockJournal) readRecord(name string, limit int64, out any) (bool, error) {
	file, err := openPrivateFile(j.dir, name, unix.O_RDONLY)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, ErrJournal
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return false, ErrJournal
	}
	if json.Unmarshal(raw, out) != nil {
		return false, ErrJournal
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(raw, canonical) {
		return false, ErrJournal
	}
	return true, nil
}

func (j *blockJournal) write(record blockJournalRecord) error {
	if !record.valid() {
		return ErrJournal
	}
	return j.writeRecord(blockJournalName, maxJournalBytes, record)
}

func (j *blockJournal) writeRecord(target string, limit int, record any) error {
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > limit {
		return ErrJournal
	}
	name := "." + target + "-" + uuid.NewString()
	tmp, err := openPrivateFile(j.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return ErrJournal
	}
	defer unix.Unlinkat(j.dir, name, 0)
	_, writeErr := tmp.Write(raw)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil ||
		unix.Renameat(j.dir, name, j.dir, target) != nil || unix.Fsync(j.dir) != nil {
		return ErrJournal
	}
	return nil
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

func validJournalDigest(value string) bool {
	_, err := hex.DecodeString(value)
	return len(value) == 64 && err == nil
}
