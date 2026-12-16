//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// state records what the driver materialized so that reset and verification
// never have to guess.
type State struct {
	Created    string            `json:"created"`
	Prefix     string            `json:"prefix"`
	RuntimeDir string            `json:"runtimeDir"`
	Namespaces []string          `json:"namespaces"`
	Services   []ServiceRef      `json:"services"`
	Guests     []GuestState      `json:"guests"`
	Wireguard  map[string]string `json:"wireguard"`
	// WireguardPrivate and WireguardPublic are keyed node:interface and
	// node:peerName; private keys stay in the 0700 runtime directory.
	WireguardPrivate map[string]string `json:"wireguardPrivate"`
	WireguardPublic  map[string]string `json:"wireguardPublic"`
}

// GuestState records one running virtual machine.
type GuestState struct {
	Name     string    `json:"name"`
	Node     string    `json:"node"`
	PID      int       `json:"pid"`
	Socket   string    `json:"socket"`
	QMP      string    `json:"qmp"`
	Disk     string    `json:"disk"`
	Seed     string    `json:"seed,omitempty"`
	Taps     []string  `json:"taps"`
	BootedAt string    `json:"bootedAt"`
	Version  string    `json:"version,omitempty"`
	Log      io.Writer `json:"-"`
}

type ServiceRef struct {
	Name string `json:"name"`
	Node string `json:"node"`
	PID  int    `json:"pid"`
}

func statePath(runtimeDir string) string { return filepath.Join(runtimeDir, "state.json") }

func loadState(runtimeDir string) (*State, error) {
	data, err := os.ReadFile(statePath(runtimeDir))
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("decode state: %w", err)
	}
	return &s, nil
}

func saveState(s *State) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(statePath(s.RuntimeDir), append(data, '\n'), 0o600)
}

// command runs an executable and returns combined output.
func command(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// mustRun fails with the command line and its output on error.
func mustRun(name string, args ...string) error {
	out, err := command(name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

func ipIn(ns string, args ...string) error {
	full := append([]string{"-n", ns}, args...)
	return mustRun("ip", full...)
}

func ipInOut(ns string, args ...string) (string, error) {
	full := append([]string{"-n", ns}, args...)
	return command("ip", full...)
}

func nftIn(ns string, script string) error {
	cmd := exec.Command("ip", "netns", "exec", ns, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft in %s: %w: %s", ns, err, strings.TrimSpace(out.String()))
	}
	return nil
}

// spawn starts a detached process inside a namespace and returns its PID after
// confirming the process is still alive.
func spawn(ns, logPath string, args ...string) (int, error) {
	full := append([]string{"netns", "exec", ns}, args...)
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	cmd := exec.Command("ip", full...)
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		log.Close()
		return 0, err
	}
	pid := cmd.Process.Pid
	// Reap in the background so the child never becomes a zombie.
	go func() { _ = cmd.Wait(); _ = log.Close() }()
	time.Sleep(150 * time.Millisecond)
	if err := syscall.Kill(pid, 0); err != nil {
		return 0, fmt.Errorf("%s exited immediately: %w", strings.Join(args, " "), err)
	}
	return pid, nil
}

func stopPID(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	for i := 0; i < 30; i++ {
		if syscall.Kill(pid, 0) != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func alive(pid int) bool { return pid > 0 && syscall.Kill(pid, 0) == nil }

func parsePID(data string) (int, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(data))
	if err != nil || pid < 1 {
		return 0, fmt.Errorf("invalid pid %q", data)
	}
	return pid, nil
}
