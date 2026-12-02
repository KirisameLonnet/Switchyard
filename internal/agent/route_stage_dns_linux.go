//go:build linux

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/platform/linuxnft"
)

// LinuxStageDNSProfile is private node configuration for an existing
// Switchyard-managed service, separate from the default system resolver.
type LinuxStageDNSProfile struct {
	ResolverID string                   `json:"resolverId"`
	Service    string                   `json:"service"`
	Native     linuxnft.LinuxDNSProfile `json:"native"`
}

func (e RoutedExecutor) linuxStageDNSPlan(staged *compiler.LinuxStagedPlan) (linuxnft.LinuxDNSProfile, linuxnft.LinuxDNSPlan, error) {
	profile, dns := e.DNS, staged.DNS
	var empty linuxnft.LinuxDNSProfile
	var noPlan linuxnft.LinuxDNSPlan
	lease := e.Leases.Prerouting
	if dns == nil || profile == nil || profile.ResolverID != dns.Scope.ResolverID || !validLinuxDNSUnit(profile.Service) ||
		profile.Native.IngressInterface != dns.IngressDevice || profile.Native.NFTPath != e.NFTPath ||
		profile.Native.NFTVersion != staged.Program.NFTVersion || profile.Native.Table != lease.Table ||
		profile.Native.Chain != lease.Chain || profile.Native.HookChain != lease.HookChain || profile.Native.HookPriority != lease.Priority ||
		profile.Native.LeaseID != lease.LeaseID || profile.Native.NamespaceDevice != lease.Device || profile.Native.NamespaceInode != lease.Inode {
		return empty, noPlan, linuxnft.ErrLinuxDNSBinding
	}
	plan, err := linuxnft.CompileLinuxDNSPlan(dns.Scope, profile.Native.Table, time.Duration(dns.TimeoutSeconds)*time.Second, dns.Groups)
	return profile.Native, plan, err
}

func validLinuxDNSUnit(unit string) bool {
	name, ok := strings.CutPrefix(unit, "switchyard-dns-")
	name, suffix := strings.CutSuffix(name, ".service")
	return ok && suffix && name != "" && len(name) <= 64 && !strings.ContainsFunc(name, func(ch rune) bool {
		return !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-')
	})
}

func (e RoutedExecutor) restartLinuxStageDNS(ctx context.Context, native linuxnft.LinuxDNSProfile, oldPID int) error {
	if e.DNS == nil || e.DNS.Native != native || !validLinuxDNSUnit(e.DNS.Service) {
		return linuxnft.ErrLinuxDNSBinding
	}
	if e.RestartDNS != nil {
		return e.RestartDNS(ctx, native, oldPID)
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	service := e.DNS.Service
	pid, err := linuxDNSSystemdPID(ctx, service)
	if err != nil || pid != oldPID {
		return linuxnft.ErrLinuxDNSBinding
	}
	if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "restart", "--", service).Run(); err != nil {
		return errors.Join(linuxnft.ErrLinuxDNSBinding, err)
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		pid, err := linuxDNSSystemdPID(ctx, service)
		raw, readErr := os.ReadFile(filepath.Join(native.Directory, "dnsmasq.pid"))
		if err == nil && readErr == nil && pid > 1 && pid != oldPID && strings.TrimSpace(string(raw)) == strconv.Itoa(pid) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(linuxnft.ErrLinuxDNSBinding, ctx.Err())
		case <-ticker.C:
		}
	}
}

func linuxDNSSystemdPID(ctx context.Context, service string) (int, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=Id,MainPID", "--", service)
	raw, err := cmd.Output()
	if err != nil || len(raw) > 4096 {
		return 0, linuxnft.ErrLinuxDNSBinding
	}
	properties := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return 0, linuxnft.ErrLinuxDNSBinding
		}
		properties[key] = value
	}
	pid, err := strconv.Atoi(properties["MainPID"])
	if err != nil || pid == 1 || pid < 0 || properties["Id"] != service {
		return 0, linuxnft.ErrLinuxDNSBinding
	}
	return pid, nil
}

func (e RoutedExecutor) verifyLinuxStageDNS(ctx context.Context, staged *compiler.LinuxStagedPlan) error {
	if staged.DNS == nil {
		return nil
	}
	profile, plan, err := e.linuxStageDNSPlan(staged)
	if err != nil {
		return err
	}
	_, err = linuxnft.ObserveLinuxDNS(ctx, profile, plan, 1)
	return err
}
