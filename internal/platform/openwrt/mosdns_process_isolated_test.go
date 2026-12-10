//go:build linux && switchyard_isolated_test

package openwrt

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRunningMosDNSIdentityOverridesUnusedPackageAndRejectsReplacement(t *testing.T) {
	parent, fixture := os.Getenv("SWITCHYARD_ISOLATED_PARENT_MOUNT"), os.Getenv("SWITCHYARD_MOSDNS_FIXTURE")
	if parent == "" || fixture == "" {
		t.Skip("requires isolated user and mount namespaces plus process fixture")
	}
	current, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil || parent == current || os.Geteuid() != 0 {
		t.Fatal("refusing host mount namespace")
	}
	program, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	// These mounts exist only in the newly-created mount namespace. No host
	// package, resolver config, or process is changed.
	for _, path := range []string{"/etc", "/usr/bin", "/usr/local"} {
		if err := unix.Mount("tmpfs", path, "tmpfs", unix.MS_NODEV|unix.MS_NOSUID, "mode=755"); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/etc/mosdns", "/usr/local/bin"} {
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	const custom = "/usr/local/bin/mosdns-v5.3.4"
	for _, path := range []string{custom, "/usr/bin/mosdns", "/usr/bin/ubus"} {
		if err := os.WriteFile(path, program, 0755); err != nil {
			t.Fatal(err)
		}
	}
	const config = "/etc/mosdns/config_custom.yaml"
	if err := os.WriteFile(config, []byte("plugins: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond) // Process timestamps have a 10 ms USER_HZ resolution.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.CommandContext(ctx, custom, "start", "-c", config)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	writeService := func(command []string) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"mosdns": map[string]any{"instances": map[string]any{"main": mosDNSProcess{PID: cmd.Process.Pid, Running: true, Command: command}}}})
		if err := os.WriteFile("/etc/mosdns/service.json", raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeService(cmd.Args)
	if version, err := ReadMosDNSVersion(t.Context()); err != nil || version != "v5.3.4" {
		t.Fatalf("used package instead of running custom instance: %q %v", version, err)
	}
	writeService([]string{"/usr/bin/mosdns", "start", "-c", config})
	if _, err := ReadMosDNSVersion(t.Context()); err == nil {
		t.Fatal("procd/process command mismatch accepted")
	}
	writeService(cmd.Args)
	if err := os.Rename(custom, filepath.Join(filepath.Dir(custom), "previous")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(custom, program, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMosDNSVersion(t.Context()); err == nil {
		t.Fatal("running executable replacement accepted")
	}
}
