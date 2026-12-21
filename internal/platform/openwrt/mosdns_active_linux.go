//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
)

const mosDNSProgram = "/usr/bin/mosdns"
const mosDNSConfigDirectory = "/etc/mosdns"

type mosDNSProcess struct {
	PID     int      `json:"pid"`
	Running bool     `json:"running"`
	Command []string `json:"command"`
}

type mosDNSRuntimeFiles struct {
	Executable         string
	ExecutableIdentity string
	ProcessID          int
	Start              uint64
	ConfigFile         string
	Config             string
	Fragment           string
}

// ObserveActiveMosDNSAddressSets requires a running procd instance using the
// matching include and a native set read for that same process and config.
func ObserveActiveMosDNSAddressSets(ctx context.Context, binding MosDNSBinding, groups []domain.DNSDomainGroup) ([]domain.DNSAddressSet, error) {
	version, err := ReadMosDNSVersion(ctx)
	if err != nil {
		return nil, err
	}
	before, plan, err := readMosDNSRuntime(ctx, binding, version, groups)
	if err != nil {
		return nil, err
	}
	observed, err := ObserveMosDNSAddressSets(ctx, plan, 1)
	if err != nil {
		return nil, err
	}
	after, _, err := readMosDNSRuntime(ctx, binding, version, groups)
	if err != nil || before != after {
		return nil, ErrMosDNSBinding
	}
	return observed, nil
}

func readMosDNSRuntime(ctx context.Context, binding MosDNSBinding, version string, groups []domain.DNSDomainGroup) (mosDNSRuntimeFiles, MosDNSPlan, error) {
	var empty mosDNSRuntimeFiles
	actualVersion, versionErr := ReadMosDNSVersion(ctx)
	if versionErr != nil || actualVersion != version {
		return empty, MosDNSPlan{}, ErrMosDNSBinding
	}
	running, config, started, err := readRunningMosDNSConfig(ctx)
	if err != nil {
		return empty, MosDNSPlan{}, err
	}
	plan, err := PrepareMosDNSPlan(binding, version, config, groups)
	if err != nil {
		return empty, MosDNSPlan{}, err
	}
	var parsed mosDNSConfig
	// Loading a separate include graph requires proof of every loaded file.
	if decodeMosDNSConfig(config, &parsed) != nil || len(parsed.Include) != 1 {
		return empty, MosDNSPlan{}, ErrMosDNSBinding
	}
	dir, err := openMosDNSFragmentDirectory()
	if err != nil {
		return empty, MosDNSPlan{}, err
	}
	defer dir.Close()
	fragment, fragmentInfo, err := readFW4Fragment(int(dir.Fd()), plan.fragmentName)
	if err != nil || !mosDNSFilePredatesProcess(fragmentInfo, started) || !bytes.Equal(fragment, plan.fragment) {
		return empty, MosDNSPlan{}, ErrMosDNSBinding
	}
	running.Fragment = observationDigest(fragment)
	return running, plan, nil
}

func readRunningMosDNSConfig(ctx context.Context) (mosDNSRuntimeFiles, []byte, time.Time, error) {
	var empty mosDNSRuntimeFiles
	raw, err := nativeQuery(ctx, "/bin/ubus", "call", "service", "list", `{"name":"mosdns","verbose":true}`)
	if err != nil {
		return empty, nil, time.Time{}, err
	}
	process, configName, err := parseMosDNSService(raw)
	if err != nil {
		return empty, nil, time.Time{}, err
	}
	proc := "/proc/" + strconv.Itoa(process.PID)
	command, err := readMosDNSProc(proc+"/cmdline", 8192)
	if err != nil || !bytes.Equal(command, []byte(strings.Join(process.Command, "\x00")+"\x00")) {
		return empty, nil, time.Time{}, ErrMosDNSBinding
	}
	executable, err := os.Stat(proc + "/exe")
	native, nativeErr := os.Lstat(process.Command[0])
	if err != nil || nativeErr != nil || !os.SameFile(executable, native) || !trustedMosDNSExecutable(native) {
		return empty, nil, time.Time{}, ErrMosDNSBinding
	}
	stat, err := readMosDNSProc(proc+"/stat", 8192)
	if err != nil {
		return empty, nil, time.Time{}, err
	}
	start, startAt, err := mosDNSProcessStarted(stat)
	if err != nil || !mosDNSFilePredatesProcess(native, startAt) {
		return empty, nil, time.Time{}, ErrMosDNSBinding
	}
	config, info, err := readMosDNSConfig(configName)
	if err != nil || !mosDNSFilePredatesProcess(info, startAt) {
		return empty, nil, time.Time{}, ErrMosDNSBinding
	}
	return mosDNSRuntimeFiles{Executable: process.Command[0], ExecutableIdentity: fmt.Sprintf("%v:%v:%v:%v", native.Sys().(*syscall.Stat_t).Dev, native.Sys().(*syscall.Stat_t).Ino, native.Size(), native.ModTime().UnixNano()), ProcessID: process.PID, Start: start, ConfigFile: configName, Config: observationDigest(config)}, config, startAt, nil
}

func readMosDNSConfig(configName string) ([]byte, os.FileInfo, error) {
	configDir, err := unix.Open(mosDNSConfigDirectory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(configDir)
	return readFW4Fragment(configDir, configName)
}

func parseMosDNSService(raw []byte) (mosDNSProcess, string, error) {
	var services map[string]struct {
		Instances map[string]mosDNSProcess `json:"instances"`
	}
	if json.Unmarshal(raw, &services) != nil || len(services["mosdns"].Instances) != 1 {
		return mosDNSProcess{}, "", ErrMosDNSBinding
	}
	for _, instance := range services["mosdns"].Instances {
		cmd := instance.Command
		if instance.PID <= 1 || !instance.Running || len(cmd) < 4 || !validMosDNSExecutablePath(cmd[0]) || cmd[1] != "start" {
			break
		}
		var cfgPath, dirPath string
		switch {
		case len(cmd) == 4 && cmd[2] == "-c":
			cfgPath = cmd[3]
		case len(cmd) == 6 && cmd[2] == "-c" && cmd[4] == "-d":
			cfgPath, dirPath = cmd[3], cmd[5]
		case len(cmd) == 6 && cmd[2] == "-d" && cmd[4] == "-c":
			dirPath, cfgPath = cmd[3], cmd[5]
		default:
			break
		}
		if dirPath != "" && filepath.Clean(dirPath) != mosDNSConfigDirectory {
			break
		}
		resolved := cfgPath
		if !filepath.IsAbs(resolved) && dirPath != "" {
			resolved = filepath.Join(filepath.Clean(dirPath), resolved)
		} else {
			resolved = filepath.Clean(resolved)
		}
		name := filepath.Base(resolved)
		if resolved == filepath.Join(mosDNSConfigDirectory, name) && (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) {
			return instance, name, nil
		}
	}
	return mosDNSProcess{}, "", ErrMosDNSBinding
}

func readMosDNSProc(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, ErrMosDNSBinding
	}
	return raw, nil
}

func mosDNSProcessStarted(raw []byte) (uint64, time.Time, error) {
	last := bytes.LastIndexByte(raw, ')')
	if last < 0 {
		return 0, time.Time{}, ErrMosDNSBinding
	}
	fields := strings.Fields(string(raw[last+1:]))
	if len(fields) <= 19 || fields[0] == "Z" || fields[0] == "X" {
		return 0, time.Time{}, ErrMosDNSBinding
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	var bootTime unix.Timespec
	now := time.Now().UTC()
	if err != nil || ticks == 0 || unix.ClockGettime(unix.CLOCK_BOOTTIME, &bootTime) != nil || bootTime.Nano() <= 0 {
		return 0, time.Time{}, ErrMosDNSBinding
	}
	// Linux exposes process start ticks in USER_HZ (100 on OpenWrt).
	tick := 10 * time.Millisecond
	if ticks > uint64(bootTime.Nano()/int64(tick)) {
		return 0, time.Time{}, ErrMosDNSBinding
	}
	age := time.Duration(bootTime.Nano()) - time.Duration(ticks)*tick
	return ticks, now.Add(-age - tick), nil
}

func mosDNSFilePredatesProcess(info os.FileInfo, started time.Time) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	changed := time.Unix(int64(stat.Ctim.Sec), int64(stat.Ctim.Nsec))
	return changed.Before(started) && info.ModTime().Before(started)
}

func validMosDNSExecutablePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}
func trustedMosDNSExecutable(info os.FileInfo) bool {
	if info == nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}
