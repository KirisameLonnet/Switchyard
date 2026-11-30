//go:build freebsd

package durablefile

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// Sync verifies UFS storage before relying on its fsync. FreeBSD 14.3 UFS
// completes vnode writes without a device-cache barrier. An installation on
// unverified or writeback UFS storage must fail rather than promise durability.
// Native ZFS and other filesystems retain their fsync semantics.
func Sync(fd int) error {
	var mounted unix.Statfs_t
	if err := unix.Fstatfs(fd, &mounted); err != nil {
		return err
	}
	if unix.ByteSliceToString(mounted.Fstypename[:]) == "ufs" {
		topology, err := unix.Sysctl("kern.geom.confxml")
		if err != nil {
			return fmt.Errorf("read UFS storage topology: %w", err)
		}
		disk, err := ufsVirtIODisk(unix.ByteSliceToString(mounted.Mntfromname[:]), topology)
		if err != nil {
			return err
		}
		mode, err := unix.SysctlUint32("dev.vtblk." + disk + ".writecache_mode")
		if err != nil || mode != 0 {
			return errors.New("UFS durable writes require verified VirtIO writethrough storage; writeback or unknown cache mode is unsupported")
		}
	}
	return unix.Fsync(fd)
}
