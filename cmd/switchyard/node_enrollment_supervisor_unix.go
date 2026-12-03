//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const maxEnrollmentExecutable = 160 << 20

type enrollmentSupervisor struct {
	directory, binary, unit, definition string
	platform                            string
	mode                                os.FileMode
	actions                             [][]string
	status                              []string
}

func prepareEnrollmentSupervisor(directory, enrollment, platform string) (*enrollmentSupervisor, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory ||
		len(directory) > 240 || strings.ContainsFunc(directory, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-", r))
	}) {
		return nil, errors.New("installing the node service requires root and a plain absolute state directory")
	}
	name := "switchyard_node_" + enrollment[:16]
	binary := filepath.Join(directory, "switchyard-agent")
	s := &enrollmentSupervisor{directory: directory, binary: binary, platform: platform, mode: 0755}
	args := binary + " node-enrollment-agent --state-dir " + directory
	switch {
	case platform == "openwrt" && fileExists("/sbin/procd"):
		s.setOpenWrtService(name, args)
	case platform == "opnsense" && fileExists("/etc/rc.subr") && fileExists("/usr/sbin/sysrc"):
		s.setFreeBSDService(name, args)
	case platform == "linux" && fileExists("/run/systemd/system") && fileExists("/usr/bin/systemctl"):
		s.unit = "/etc/systemd/system/" + name + ".service"
		s.mode = 0644
		s.definition = "[Unit]\nDescription=Switchyard node inventory\nWants=network-online.target\nAfter=network-online.target\n\n" +
			"[Service]\nExecStart=" + args + "\nRestart=on-failure\nRestartSec=5s\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n"
		s.actions = [][]string{{"/usr/bin/systemctl", "daemon-reload"}, {"/usr/bin/systemctl", "enable", "--now", name + ".service"}}
	case platform == "linux" && fileExists("/sbin/openrc-run") && fileExists("/sbin/rc-update"):
		s.unit = "/etc/init.d/" + name
		s.definition = "#!/sbin/openrc-run\n" +
			"command=" + binary + "\ncommand_args=\"node-enrollment-agent --state-dir " + directory + "\"\n" +
			"supervisor=supervise-daemon\nrespawn_delay=5\ndepend() { need net; }\n"
		s.actions = [][]string{{"/sbin/rc-update", "add", name, "default"}, {"/sbin/rc-service", name, "start"}}
		s.status = []string{"/sbin/rc-service", name, "status"}
	default:
		return nil, errors.New("supported node service manager is unavailable")
	}
	return s, nil
}

func (s *enrollmentSupervisor) setOpenWrtService(name, args string) {
	s.unit = "/etc/init.d/" + name
	s.definition = "#!/bin/sh /etc/rc.common\nSTART=95\nUSE_PROCD=1\nstart_service() {\n" +
		"    procd_open_instance\n    procd_set_param command " + args +
		"\n    procd_set_param respawn\n    procd_close_instance\n}\n"
	s.actions = [][]string{{s.unit, "enable"}, {s.unit, "start"}}
}

func (s *enrollmentSupervisor) setFreeBSDService(name, args string) {
	s.unit = "/usr/local/etc/rc.d/" + name
	pid := "/var/run/" + name + ".pid"
	s.definition = "#!/bin/sh\n# PROVIDE: " + name + "\n# REQUIRE: NETWORKING\n# KEYWORD: shutdown\n" +
		". /etc/rc.subr\nname=" + name + "\nrcvar=" + name + "_enable\npidfile=" + pid +
		"\ncommand=/usr/sbin/daemon\ncommand_args=\"-r -S -m 2 -T " + name + " -P " + pid + " " + args + "\"\n" +
		"load_rc_config \"$name\"\nrun_rc_command \"$1\"\n"
	s.actions = [][]string{{"/usr/sbin/sysrc", name + "_enable=YES"}, {"/usr/sbin/service", name, "start"}}
	s.status = []string{"/usr/sbin/service", name, "onestatus"}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (s *enrollmentSupervisor) install(ctx context.Context) error {
	return s.installUnit(ctx, func() error {
		if err := ensureEnrollmentNativeActions(ctx, s.platform); err != nil {
			return err
		}
		if s.platform == "opnsense" {
			watch := enrollmentSupervisor{mode: 0755}
			watch.setFreeBSDService(filepath.Base(s.unit)+"_watch", s.binary+" node-opnsense-watch")
			return watch.installUnit(ctx, nil)
		}
		if s.platform == "openwrt" {
			watch := enrollmentSupervisor{mode: 0755}
			watch.setOpenWrtService(filepath.Base(s.unit)+"_watch", s.binary+" node-openwrt-watch")
			return watch.installUnit(ctx, nil)
		}
		return nil
	})
}

func (s *enrollmentSupervisor) installUnit(ctx context.Context, prepare func() error) error {
	existing, err := os.Lstat(s.unit)
	if err == nil {
		if !existing.Mode().IsRegular() || existing.Size() != int64(len(s.definition)) {
			return errors.New("existing node service definition differs")
		}
		data, readErr := os.ReadFile(s.unit)
		if readErr != nil || !bytes.Equal(data, []byte(s.definition)) {
			return errors.New("existing node service definition differs")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if prepare != nil {
		if err := prepare(); err != nil {
			return err
		}
	}
	if existing != nil && len(s.status) != 0 && exec.CommandContext(ctx, s.status[0], s.status[1:]...).Run() == nil {
		return nil
	}
	if existing == nil {
		file, err := os.OpenFile(s.unit, os.O_WRONLY|os.O_CREATE|os.O_EXCL, s.mode)
		if err != nil {
			return err
		}
		_, writeErr := io.WriteString(file, s.definition)
		closeErr := errors.Join(file.Sync(), file.Close())
		if err := errors.Join(writeErr, closeErr); err != nil {
			return err
		}
	}
	for _, action := range s.actions {
		if err := exec.CommandContext(ctx, action[0], action[1:]...).Run(); err != nil {
			return fmt.Errorf("start configured node supervisor: %w", err)
		}
	}
	return nil
}

func (s *enrollmentSupervisor) copyExecutable() error {
	executable, err := os.Executable()
	if err != nil || executable == s.binary {
		return err
	}
	source, err := os.Open(executable)
	if err != nil {
		return err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxEnrollmentExecutable {
		return errors.New("cannot install node executable")
	}
	if matchesInstalledEnrollmentExecutable(s.binary, source, info.Size()) {
		return nil
	}
	target, err := os.CreateTemp(s.directory, ".switchyard-agent-")
	if err != nil {
		return err
	}
	defer os.Remove(target.Name())
	count, copyErr := io.Copy(target, io.LimitReader(source, maxEnrollmentExecutable+1))
	if err := errors.Join(copyErr, target.Chmod(0700), target.Sync(), target.Close()); err != nil {
		return err
	}
	if count != info.Size() {
		return errors.New("node executable changed during installation")
	}
	return os.Rename(target.Name(), s.binary)
}

func matchesInstalledEnrollmentExecutable(path string, source *os.File, size int64) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != 0700 || info.Size() != size {
		return false
	}
	existing, err := os.Open(path)
	if err != nil {
		return false
	}
	defer existing.Close()
	installed, expected := sha256.New(), sha256.New()
	installedSize, readErr := io.Copy(installed, io.LimitReader(existing, size+1))
	sourceSize, sourceErr := io.Copy(expected, io.NewSectionReader(source, 0, size))
	return readErr == nil && sourceErr == nil && installedSize == size && sourceSize == size &&
		bytes.Equal(installed.Sum(nil), expected.Sum(nil))
}
