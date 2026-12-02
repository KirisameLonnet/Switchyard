//go:build linux

package linuxnft

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

const linuxDNSBaseFile = "dnsmasq.conf"
const linuxDNSFragmentFile = "switchyard-dns.conf"
const linuxDNSPIDFile = "dnsmasq.pid"

func openLinuxDNSProfile(profile LinuxDNSProfile) (*os.File, error) {
	for _, path := range []string{profile.Directory, profile.DnsmasqPath, profile.NFTPath} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n\t \\#") {
			return nil, ErrLinuxDNSBinding
		}
	}
	lease := profile.blockLease()
	if !validNFTLease(profile.NFTPath, lease) || !validInterface(profile.IngressInterface) || profile.NFTVersion == "" {
		return nil, ErrLinuxDNSBinding
	}
	if err := verifyNamespace(lease); err != nil {
		return nil, err
	}
	fd, err := unix.Open(profile.Directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(ErrLinuxDNSBinding, err)
	}
	file := os.NewFile(uintptr(fd), profile.Directory)
	info, err := file.Stat()
	if err != nil || !linuxDNSOwned(info) {
		file.Close()
		return nil, ErrLinuxDNSBinding
	}
	return file, nil
}

func (p LinuxDNSProfile) blockLease() BlockLease {
	return BlockLease{LeaseID: p.LeaseID, Table: p.Table, Chain: p.Chain, HookChain: p.HookChain, Priority: p.HookPriority,
		Device: p.NamespaceDevice, Inode: p.NamespaceInode}
}

func linuxDNSOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && info.Mode().Perm()&0022 == 0
}

func readLinuxDNSFile(dir *os.File, name string) ([]byte, os.FileInfo, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !linuxDNSOwned(info) || info.Sys().(*syscall.Stat_t).Nlink != 1 ||
		info.Size() <= 0 || info.Size() > linuxDNSMaxConfig {
		return nil, nil, ErrLinuxDNSBinding
	}
	raw, err := io.ReadAll(io.LimitReader(file, linuxDNSMaxConfig+1))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || int64(len(raw)) != info.Size() || after.Size() != info.Size() ||
		linuxDNSFileChangedAt(info) != linuxDNSFileChangedAt(after) {
		return nil, nil, ErrLinuxDNSConflict
	}
	return raw, after, nil
}

// linuxDNSCandidate replaces the single managed include with candidate text
// for the native syntax check. The immutable profile stays on disk.
func linuxDNSCandidate(profile LinuxDNSProfile, base, include []byte) ([]byte, error) {
	wantInclude := filepath.Join(profile.Directory, linuxDNSFragmentFile)
	wantPID := filepath.Join(profile.Directory, linuxDNSPIDFile)
	var pid, selected, bound, excluded, hooked int
	var result bytes.Buffer
	for _, entry := range bytes.Split(base, []byte("\n")) {
		line := strings.TrimSpace(string(entry))
		key, value, _ := strings.Cut(line, "=")
		switch strings.TrimSpace(key) {
		case "conf-file":
			if value != wantInclude {
				return nil, ErrLinuxDNSBinding
			}
			hooked++
			result.Write(include)
			continue
		case "pid-file":
			if value != wantPID {
				return nil, ErrLinuxDNSBinding
			}
			pid++
		case "interface":
			if value != profile.IngressInterface {
				return nil, ErrLinuxDNSBinding
			}
			selected++
		case "except-interface":
			if value != "lo" || profile.IngressInterface == "lo" {
				return nil, ErrLinuxDNSBinding
			}
			excluded++
		case "bind-interfaces":
			bound++
		case "conf-dir", "conf-script", "nftset", "ipset", "listen-address", "bind-dynamic", "enable-ra", "enable-tftp":
			return nil, ErrLinuxDNSBinding
		default:
			if strings.HasPrefix(key, "dhcp-") || strings.HasPrefix(key, "pxe-") || strings.ContainsAny(line, "\x00\r\\") {
				return nil, ErrLinuxDNSBinding
			}
		}
		result.Write(entry)
		result.WriteByte('\n')
	}
	if hooked != 1 || pid != 1 || selected != 1 || bound != 1 || profile.IngressInterface != "lo" && excluded != 1 {
		return nil, ErrLinuxDNSBinding
	}
	return result.Bytes(), nil
}

type linuxDNSProcess struct {
	PID   int
	Ticks uint64
}

func readLinuxDNSProcess(profile LinuxDNSProfile, dir *os.File, files ...os.FileInfo) (linuxDNSProcess, error) {
	var empty linuxDNSProcess
	pidFile, _, err := readLinuxDNSFile(dir, linuxDNSPIDFile)
	if err != nil {
		return empty, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidFile)))
	if err != nil || pid <= 1 {
		return empty, ErrLinuxDNSBinding
	}
	proc := "/proc/" + strconv.Itoa(pid)
	command, err := readLinuxDNSProc(proc+"/cmdline", 8192)
	expected := profile.DnsmasqPath + "\x00--keep-in-foreground\x00--conf-file=" + filepath.Join(profile.Directory, linuxDNSBaseFile) + "\x00"
	if err != nil || string(command) != expected {
		return empty, ErrLinuxDNSBinding
	}
	exe, err := os.Stat(proc + "/exe")
	binary, binErr := os.Stat(profile.DnsmasqPath)
	var netns unix.Stat_t
	if err != nil || binErr != nil || !os.SameFile(exe, binary) || unix.Stat(proc+"/ns/net", &netns) != nil ||
		uint64(netns.Dev) != profile.NamespaceDevice || netns.Ino != profile.NamespaceInode {
		return empty, ErrLinuxDNSBinding
	}
	stat, err := readLinuxDNSProc(proc+"/stat", 8192)
	if err != nil {
		return empty, err
	}
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return empty, ErrLinuxDNSBinding
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) <= 19 || fields[0] == "Z" || fields[0] == "X" {
		return empty, ErrLinuxDNSBinding
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	var boot unix.Timespec
	now := time.Now().UTC()
	tick := 10 * time.Millisecond // Linux /proc starttime USER_HZ = 100.
	if err != nil || ticks == 0 || unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil || boot.Nano() <= 0 ||
		ticks > uint64(boot.Nano()/int64(tick)) {
		return empty, ErrLinuxDNSBinding
	}
	start := now.Add(time.Duration(ticks)*tick - time.Duration(boot.Nano()) - tick)
	for _, file := range files {
		if !linuxDNSFileChangedAt(file).Before(start) || !file.ModTime().Before(start) {
			return empty, ErrLinuxDNSConflict
		}
	}
	return linuxDNSProcess{PID: pid, Ticks: ticks}, nil
}

func readLinuxDNSProc(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, ErrLinuxDNSBinding
	}
	return raw, nil
}

func linuxDNSFileChangedAt(info os.FileInfo) time.Time {
	native := info.Sys().(*syscall.Stat_t)
	return time.Unix(int64(native.Ctim.Sec), int64(native.Ctim.Nsec))
}

func swapLinuxDNSInclude(dir *os.File, old, candidate []byte) error {
	fd := int(dir.Fd())
	temp := ".include-" + uuid.NewString()
	created, err := unix.Openat(fd, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = unix.Unlinkat(fd, temp, 0)
		}
	}()
	file := os.NewFile(uintptr(created), temp)
	_, writeErr := file.Write(candidate)
	syncErr := file.Sync()
	if err := errors.Join(writeErr, syncErr, file.Close()); err != nil {
		return err
	}
	if err := unix.Renameat2(fd, temp, fd, linuxDNSFragmentFile, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	displaced, _, err := readLinuxDNSFile(dir, temp)
	if err != nil || !bytes.Equal(displaced, old) {
		active, _, activeErr := readLinuxDNSFile(dir, linuxDNSFragmentFile)
		if activeErr != nil || !bytes.Equal(active, candidate) || unix.Renameat2(fd, temp, fd, linuxDNSFragmentFile, unix.RENAME_EXCHANGE) != nil {
			// Preserve the displaced file for operator recovery.
			cleanup = false
		}
		return ErrLinuxDNSConflict
	}
	return dir.Sync()
}
