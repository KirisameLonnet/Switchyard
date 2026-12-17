//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	guestImageDirEnv = "SWITCHYARD_TAKEOVER_IMAGES"
	qemuImage        = "switchyard-qemu:local"
)

func imageCache() string {
	if dir := os.Getenv(guestImageDirEnv); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "/nonexistent"
	}
	return filepath.Join(home, ".cache", "switchyard", "images")
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyGuestImages checks every declared image against its official digest
// before any virtual machine starts.
func verifyGuestImages(t *Topology) error {
	for _, g := range t.Guests {
		path := filepath.Join(imageCache(), g.Image)
		sum, err := fileSHA256(path)
		if err != nil {
			return fmt.Errorf("guest %s: %w; run internal/integration/takeoverlab/fetch-images.sh", g.Name, err)
		}
		if !strings.EqualFold(sum, g.ImageSHA256) {
			return fmt.Errorf("guest %s: %s digest %s does not match %s", g.Name, g.Image, sum, g.ImageSHA256)
		}
	}
	return nil
}

func qemuAvailable() error {
	if _, err := exec.LookPath("docker"); err != nil {
		return fmt.Errorf("docker is required to run QEMU guests: %w", err)
	}
	if out, err := command("docker", "image", "inspect", "--format", "{{.Id}}", qemuImage); err != nil {
		return fmt.Errorf("QEMU container image %s missing (build it with docker build -t %s internal/integration/takeoverlab/qemu): %s",
			qemuImage, qemuImage, strings.TrimSpace(out))
	}
	return nil
}

// tapName keeps the interface name within the kernel's 15-character limit.
func tapName(guest string, index int) string {
	short := guest
	if len(short) > 5 {
		short = short[:5]
	}
	return fmt.Sprintf("swy%d%s", index, short)
}

func guestMAC(guest string, index int) string {
	sum := sha256.Sum256([]byte("switchyard-takeover-" + guest))
	return fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", sum[0], sum[1], sum[2], index&0xff, (index>>8)&0xff)
}

// overlayDisk builds a disposable copy-on-write layer; the verified base image
// is never written.
func overlayDisk(t *Topology, g Guest) (string, error) {
	base := guestBasePath(g)
	if g.baseOverride != "" {
		base = g.baseOverride
	}
	dir := filepath.Join(t.RuntimeDir, "guests")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	disk := filepath.Join(dir, g.Name+".qcow2")
	_ = os.Remove(disk)
	format := guestBaseFormat(g)
	if g.baseOverride != "" {
		format = g.ImageKind
		if format == "" {
			format = "qcow2"
		}
	}
	args := []string{"create", "-q", "-f", "qcow2", "-F", format, "-b", base}
	if g.DiskSize != "" {
		args = append(args, g.DiskSize)
	}
	args = append(args, disk)
	// qemu-img comes from the same pinned container so no host package is used.
	if out, err := command("docker", append([]string{"run", "--rm", "--entrypoint", "qemu-img",
		"-v", imageCache() + ":" + imageCache() + ":ro", "-v", dir + ":" + dir, qemuImage}, args...)...); err != nil {
		return "", fmt.Errorf("qemu-img create: %w: %s", err, strings.TrimSpace(out))
	}
	return disk, nil
}

// startGuest boots one virtual machine and waits for its serial console.
func startGuest(t *Topology, g Guest, s *State) (*GuestState, error) {
	disk, err := overlayDisk(t, g)
	if err != nil {
		return nil, err
	}
	guestDir := filepath.Join(t.RuntimeDir, "guests")
	socket := filepath.Join(guestDir, g.Name+".serial.sock")
	qmp := filepath.Join(guestDir, g.Name+".qmp.sock")
	_ = os.Remove(socket)
	_ = os.Remove(qmp)
	st := &GuestState{Name: g.Name, Node: g.Node, Socket: socket, Disk: disk, QMP: qmp,
		BootedAt: time.Now().UTC().Format(time.RFC3339)}
	if seed := t.runtimeSeeds[g.Name]; seed != nil {
		st.Seed = seed.path
	}
	for i := range g.NICs {
		st.Taps = append(st.Taps, tapName(g.Name, i))
	}
	args := qemuArgs(g, st)
	logPath := filepath.Join(guestDir, g.Name+".log")
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	dockerArgs := []string{"run", "--rm", "--name", "swy1422-" + g.Name,
		"--device", "/dev/kvm", "--device", "/dev/net/tun", "--cap-add", "NET_ADMIN",
		"--network", "host",
		"-v", imageCache() + ":" + imageCache() + ":ro",
		"-v", guestDir + ":" + guestDir, qemuImage}
	dockerArgs = append(dockerArgs, args...)
	// A stale container with the same name would make docker run exit at once
	// without QEMU ever starting, so clear it first and surface docker's error.
	_, _ = command("docker", "rm", "-f", "swy1422-"+g.Name)
	cmd := exec.Command("docker", dockerArgs...)
	cmd.Stdout = log
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, fmt.Errorf("guest %s: docker run: %w", g.Name, err)
	}
	dockerPID := cmd.Process.Pid
	go func() { _ = cmd.Wait(); _ = log.Close() }()
	st.PID = dockerPID
	// The console client traces the real serial stream through the same log so
	// a stuck boot is readable from the guest log.
	trace, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	st.Log = trace
	for range 600 {
		if _, err := os.Stat(socket); err == nil {
			// QEMU creates the socket as root inside the container; the console
			// client runs as the invoking user.
			_ = os.Chmod(socket, 0o660)
			return st, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	diag, _ := command("docker", "logs", "--tail", "20", "swy1422-"+g.Name)
	return nil, fmt.Errorf("guest %s did not open its serial console; docker: %s; log: %s",
		g.Name, strings.TrimSpace(diag), logPath)
}

func qemuArgs(g Guest, st *GuestState) []string {
	machine := g.Machine
	if machine == "" {
		machine = "q35"
	}
	memory := g.MemoryMB
	if memory == 0 {
		memory = 512
	}
	cpus := g.CPUs
	if cpus == 0 {
		cpus = 2
	}
	// The guest always boots from the qcow2 overlay, whatever the base image
	// format is; ImageKind only describes the backing file.
	format := "qcow2"
	args := []string{"-name", g.Name, "-machine", machine + ",accel=kvm", "-cpu", "host",
		"-m", strconv.Itoa(memory), "-smp", strconv.Itoa(cpus),
		"-nodefaults", "-display", "none",
		"-monitor", "none",
		"-serial", "unix:" + st.Socket + ",server=on,wait=off",
		// The product refuses UFS installs on writeback storage, so the replica
		// disk is writethrough like the production VirtIO disks.
		"-drive", "file=" + st.Disk + ",if=virtio,format=" + format + ",media=disk,cache=writethrough"}
	// NICs must claim the first virtio slots: the firmware's importer and
	// interface assignment enumerate NICs first, so a helper disk added ahead of
	// them would take the NIC slot and leave the guest with no interfaces.
	for i := range g.NICs {
		args = append(args,
			"-netdev", "tap,id=net"+strconv.Itoa(i)+",ifname="+st.Taps[i]+",script=no,downscript=no",
			"-device", "virtio-net-pci,netdev=net"+strconv.Itoa(i)+",mac="+guestMAC(g.Name, i))
	}
	if g.UpgradeTo == "" {
		// A guest that upgrades must be allowed to reboot in place; otherwise a
		// crash loop is a bug and exiting makes it visible.
		args = append(args, "-no-reboot")
	}
	if g.ManagementNIC {
		// A user-mode NIC gives the guest the update mirror without joining any
		// replica segment; the first-boot upgrade never carries replica traffic.
		args = append(args,
			"-netdev", "user,id=mgmt,net=10.0.2.0/24,host=10.0.2.2",
			"-device", "virtio-net-pci,netdev=mgmt,mac="+guestMAC(g.Name, len(g.NICs)))
	}
	// The seed disk is attached after every NIC so the firmware still sees its
	// interfaces; OPNsense's importer reads /conf/config.xml from this disk on
	// boot, which imports the rendered configuration without a shell paste.
	if st.Seed != "" {
		// The OPNsense importer mounts the volume read-write, so only the
		// OpenWrt seed is attached read-only. The seed is rebuilt on every run.
		ro := ",readonly=on"
		if g.Product == "opnsense" {
			ro = ""
		}
		args = append(args, "-drive", "file="+st.Seed+",if=virtio,format=raw,media=disk"+ro)
	}
	return args
}

// attachGuestTaps moves each guest TAP into its switch namespace and enslaves
// it to that switch's bridge, so the guest sits on the same L2 segment as the
// namespace peers it replaces. Linux keeps the TAP bound to the open fd across
// the move, which is what lets QEMU keep using it.
func attachGuestTaps(t *Topology, g Guest, st *GuestState) error {
	for i, nic := range g.NICs {
		tap := st.Taps[i]
		ns := nsName(t, nic.Namespace)
		var lastErr error
		for range 100 {
			if _, err := command("ip", "link", "show", tap); err == nil {
				lastErr = nil
				break
			}
			lastErr = fmt.Errorf("guest %s TAP %s missing", g.Name, tap)
			time.Sleep(100 * time.Millisecond)
		}
		if lastErr != nil {
			return lastErr
		}
		if err := mustRun("ip", "link", "set", tap, "netns", ns); err != nil {
			return fmt.Errorf("guest %s TAP %s to %s: %w", g.Name, tap, ns, err)
		}
		if err := ipIn(ns, "link", "set", tap, "master", switchBridge(t, nic.Namespace)); err != nil {
			return err
		}
		if err := ipIn(ns, "link", "set", tap, "up"); err != nil {
			return err
		}
	}
	return nil
}

// stopGuest removes the container and the host-side bridge and veths it needed,
// so a reset leaves no guest networking behind.
func stopGuest(g Guest) {
	_, _ = command("docker", "rm", "-f", "swy1422-"+g.Name)
	// Each guest TAP lives in a switch namespace, which the namespace removal
	// already deletes; a TAP left in the host namespace after a crash is removed
	// here by its own name.
	for i := range g.NICs {
		_, _ = command("ip", "link", "del", tapName(g.Name, i))
	}
}
