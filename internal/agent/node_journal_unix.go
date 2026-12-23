//go:build linux || freebsd

package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
	"switchyard/internal/platform/durablefile"
)

var ErrJournal = errors.New("node block journal is unavailable")
var ErrJournalBusy = errors.New("node block journal is locked by another operation")

type nodeJournal struct {
	dir  int
	lock *os.File
}

func openNodeJournal(path string) (*nodeJournal, error) {
	journal, err := openNodeJournalRaw(path)
	if err != nil {
		return nil, err
	}
	_, fenced, err := readRouteAuthorityFence(journal, nil)
	if err != nil || fenced {
		journal.close()
		if err != nil {
			return nil, err
		}
		return nil, ErrRouteAuthorityFenced
	}
	return journal, nil
}

// openNodeJournalShared opens a node journal under a shared advisory lock so
// concurrent read-only consumers (such as the DNS gate) do not contend with
// each other while still serializing behind exclusive apply/restore transitions.
func openNodeJournalShared(ctx context.Context, path string) (*nodeJournal, error) {
	journal, err := openNodeJournalSharedRaw(ctx, path)
	if err != nil {
		return nil, err
	}
	_, fenced, err := readRouteAuthorityFence(journal, nil)
	if err != nil || fenced {
		journal.close()
		if err != nil {
			return nil, err
		}
		return nil, ErrRouteAuthorityFenced
	}
	return journal, nil
}

func openNodeJournalRaw(path string) (*nodeJournal, error) {
	return openNodeJournalLocked(context.Background(), path, unix.LOCK_EX, false)
}

func openNodeJournalSharedRaw(ctx context.Context, path string) (*nodeJournal, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return openNodeJournalLocked(ctx, path, unix.LOCK_SH, true)
}

// peekNodeJournal opens the journal for reading without its lock. Records are
// replaced by rename, so each read is one complete record, but it may already be
// superseded: a peek never proves the installed state and must not be written.
func peekNodeJournal(path string) (*nodeJournal, error) {
	dir, err := openJournalDir(path)
	if err != nil {
		return nil, err
	}
	return &nodeJournal{dir: dir}, nil
}

func openJournalDir(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, ErrJournal
	}
	dir, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrJournal
	}
	var info unix.Stat_t
	if unix.Fstat(dir, &info) != nil || info.Uid != uint32(os.Geteuid()) || info.Mode&0077 != 0 {
		unix.Close(dir)
		return -1, ErrJournal
	}
	return dir, nil
}

func openNodeJournalLocked(ctx context.Context, path string, lockOp int, wait bool) (*nodeJournal, error) {
	dir, err := openJournalDir(path)
	if err != nil {
		return nil, err
	}
	lock, err := openPrivateFile(dir, ".lock", unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		unix.Close(dir)
		return nil, ErrJournal
	}
	for {
		err = unix.Flock(int(lock.Fd()), lockOp|unix.LOCK_NB)
		if err == nil {
			return &nodeJournal{dir: dir, lock: lock}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			lock.Close()
			unix.Close(dir)
			return nil, ErrJournal
		}
		if !wait {
			lock.Close()
			unix.Close(dir)
			return nil, ErrJournalBusy
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			lock.Close()
			unix.Close(dir)
			return nil, ErrJournalBusy
		case <-timer.C:
		}
	}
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

func (j *nodeJournal) close() {
	if j.lock != nil {
		j.lock.Close()
	}
	unix.Close(j.dir)
}

func (j *nodeJournal) readRawRecord(name string, limit int64) ([]byte, bool, error) {
	file, err := openPrivateFile(j.dir, name, unix.O_RDONLY)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, ErrJournal
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, false, ErrJournal
	}
	return raw, true, nil
}

func (j *nodeJournal) readRecord(name string, limit int64, out any) (bool, error) {
	raw, found, err := j.readRawRecord(name, limit)
	if err != nil || !found {
		return found, err
	}
	if err := decodeJournalRecord(raw, out); err != nil {
		return false, err
	}
	return true, nil
}

func decodeJournalRecord(raw []byte, out any) error {
	if json.Unmarshal(raw, out) != nil {
		return ErrJournal
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ErrJournal
	}
	return nil
}

func (j *nodeJournal) writeRecord(target string, limit int, record any) error {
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
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return errors.Join(ErrJournal, err)
	}
	if err := unix.Renameat(j.dir, name, j.dir, target); err != nil {
		return errors.Join(ErrJournal, err)
	}
	if err := durablefile.Sync(j.dir); err != nil {
		return errors.Join(ErrJournal, err)
	}
	return nil
}

func validJournalDigest(value string) bool {
	_, err := hex.DecodeString(value)
	return len(value) == 64 && err == nil
}
