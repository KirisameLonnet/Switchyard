//go:build linux

package openwrt

import (
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

var ErrFW4FragmentConflict = errors.New("OpenWrt managed fw4 fragment was changed outside this batch")

func openFW4FragmentDirectory() (*os.File, error) {
	etc, err := unix.Open("/etc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrFW4Lease
	}
	defer unix.Close(etc)
	scope, err := openFW4Owned(etc, "switchyard", unix.S_IFDIR)
	if err != nil {
		return nil, err
	}
	defer scope.Close()
	return openFW4Owned(int(scope.Fd()), "fw4.d", unix.S_IFDIR)
}

func readFW4Fragment(dir int, name string) ([]byte, os.FileInfo, error) {
	file, err := openFW4Owned(dir, name, unix.S_IFREG)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || before.Size() <= 0 || before.Size() > maxFW4Fragment {
		return nil, nil, ErrFW4Lease
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxFW4Fragment+1))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || int64(len(raw)) != before.Size() || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return nil, nil, ErrFW4FragmentConflict
	}
	return raw, after, nil
}

// swapFW4Fragment exchanges one native include with fully synced bytes. It
// checks the displaced file too, so a writer that won the last instant before
// the exchange keeps its edit. An unknown exchange leaves both files intact.
func swapFW4Fragment(dir int, name string, before, candidate []byte) error {
	if len(before) == 0 || len(before) > maxFW4Fragment || len(candidate) == 0 || len(candidate) > maxFW4Fragment {
		return ErrFW4Lease
	}
	previous, identity, err := readFW4Fragment(dir, name)
	if err != nil || !bytes.Equal(before, previous) {
		return errors.Join(ErrFW4FragmentConflict, err)
	}
	if bytes.Equal(before, candidate) {
		return nil
	}
	staged := ".swap-" + uuid.NewString()
	fd, err := unix.Openat(dir, staged, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	removeStaged := true
	defer func() {
		if removeStaged {
			_ = unix.Unlinkat(dir, staged, 0)
		}
	}()
	tmp := os.NewFile(uintptr(fd), staged)
	_, writeErr := tmp.Write(candidate)
	syncErr := tmp.Sync()
	stagedIdentity, statErr := tmp.Stat()
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, syncErr, statErr, closeErr); err != nil {
		return err
	}
	fresh, freshIdentity, err := readFW4Fragment(dir, name)
	if err != nil || !bytes.Equal(before, fresh) || !os.SameFile(identity, freshIdentity) {
		return errors.Join(ErrFW4FragmentConflict, err)
	}
	if err := unix.Renameat2(dir, staged, dir, name, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	removeStaged = false
	displaced, displacedIdentity, err := readFW4Fragment(dir, staged)
	if err != nil || !bytes.Equal(before, displaced) || !os.SameFile(identity, displacedIdentity) {
		current, currentIdentity, readErr := readFW4Fragment(dir, name)
		if readErr == nil && bytes.Equal(candidate, current) && os.SameFile(stagedIdentity, currentIdentity) {
			restore := unix.Renameat2(dir, staged, dir, name, unix.RENAME_EXCHANGE)
			if restore == nil {
				removeStaged = true
			}
			return errors.Join(ErrFW4FragmentConflict, err, restore, unix.Fsync(dir))
		}
		return errors.Join(ErrFW4FragmentConflict, err, readErr, unix.Fsync(dir))
	}
	current, currentIdentity, err := readFW4Fragment(dir, name)
	if err != nil || !bytes.Equal(candidate, current) || !os.SameFile(stagedIdentity, currentIdentity) {
		return errors.Join(ErrFW4FragmentConflict, err, unix.Fsync(dir))
	}
	if err := unix.Fsync(dir); err != nil {
		return err
	}
	return errors.Join(unix.Unlinkat(dir, staged, 0), unix.Fsync(dir))
}
