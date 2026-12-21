//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

const dnsmasqPFBinary = "/usr/local/sbin/dnsmasq"
const dnsmasqPFPID = "/var/run/dnsmasq.pid"
const unboundPFConfig = "/var/unbound/unbound.conf"
const unboundPFForwards = "/var/unbound/etc/dot.conf"
const unboundPFPID = "/var/run/unbound.pid"

type DnsmasqPFPreparation = domain.OPNsenseDNSBaseline

// PrepareDnsmasqPFPlan verifies the installed capability, running resolver,
// owned native aliases and current include files, then runs dnsmasq's syntax
// test on the isolated fragment. It performs no writes or reloads.
func PrepareDnsmasqPFPlan(ctx context.Context, plan DnsmasqPFPlan) (DnsmasqPFPreparation, error) {
	prepared, err := readDnsmasqPFNative(ctx, plan, false)
	if err != nil {
		return DnsmasqPFPreparation{}, err
	}
	return prepared, validateDnsmasqPFFragment(ctx, plan)
}

func validateDnsmasqPFFragment(ctx context.Context, plan DnsmasqPFPlan) error {
	if _, err := queryInput(ctx, bytes.NewReader(plan.fragment), dnsmasqPFBinary, "--test", "--conf-file=/dev/stdin"); err != nil {
		return fmt.Errorf("%w: installed dnsmasq rejected the scoped fragment", ErrDnsmasqPF)
	}
	return verifyDnsmasqPFUnbound(ctx, plan)
}

func verifyDnsmasqPFUnbound(ctx context.Context, plan DnsmasqPFPlan) error {
	var suffixes []string
	// The candidate fragment contains only the new selectors, even when
	// the transition still inspects the old aliases for safe withdrawal.
	for _, item := range dnsmasqPFSettings(plan.fragment) {
		selector, _, _ := strings.Cut(strings.TrimPrefix(item.value, "/"), "/")
		suffixes = append(suffixes, selector)
	}
	if len(suffixes) == 0 {
		return nil
	}
	unavailable := domain.ResolverForwardingFailure(suffixes)
	config, _, err := readDnsmasqPFFile(dnsmasqPFConfig, dnsmasqPFMaxConfig)
	if err != nil {
		return errors.Join(unavailable, err)
	}
	port := uint64(53)
	for _, item := range dnsmasqPFSettings(config) {
		if item.key == "port" {
			port, _ = strconv.ParseUint(item.value, 10, 16)
		}
	}
	ingress, err := net.InterfaceByName(plan.binding.IngressDevice)
	if err != nil {
		return errors.Join(unavailable, err)
	}
	addresses, err := ingress.Addrs()
	if err != nil {
		return errors.Join(unavailable, err)
	}
	var listeners []netip.Addr
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Addr().IsGlobalUnicast() {
			listeners = append(listeners, prefix.Addr().Unmap())
		}
	}
	const control = "/usr/local/sbin/unbound-control"
	config, configAt, err := readDnsmasqPFFile(unboundPFConfig, dnsmasqPFMaxConfig)
	if err != nil || !bytes.Contains(config, []byte("\ninclude: /var/unbound/etc/*.conf\n")) {
		return errors.Join(unavailable, errors.New("native Unbound configuration could not be read"), err)
	}
	declared, declaredAt, declaredErr := readDnsmasqPFFile(unboundPFForwards, dnsmasqPFMaxConfig)
	pid, pidAt, pidErr := readDnsmasqPFFile(unboundPFPID, 32)
	if pidErr != nil || declaredErr != nil || pidAt.Before(configAt) || pidAt.Before(declaredAt) {
		return errors.Join(unavailable, errors.New("native Unbound forwarding file is not part of the running configuration"), pidErr, declaredErr)
	}
	server := []string{"-c", unboundPFConfig, "-s", "127.0.0.1@953"}
	ingressPort, err := query(ctx, control, append(server, "get_option", "port")...)
	if err != nil || strings.TrimSpace(ingressPort) != "53" {
		return errors.Join(unavailable, errors.New("native Unbound on port 53 could not be verified"), err)
	}
	forwards, err := query(ctx, control, append(server, "list_forwards")...)
	if err != nil {
		return errors.Join(unavailable, err)
	}
	currentPID, currentStart, err := readDnsmasqPFFile(unboundPFPID, 32)
	currentDeclaration, currentAt, declarationErr := readDnsmasqPFFile(unboundPFForwards, dnsmasqPFMaxConfig)
	if err != nil || declarationErr != nil || !currentStart.Equal(pidAt) || !bytes.Equal(pid, currentPID) ||
		!currentAt.Equal(declaredAt) || !bytes.Equal(declared, currentDeclaration) {
		return errors.Join(unavailable, errors.New("native Unbound forwarding changed during preflight"), err, declarationErr)
	}
	if missing := unboundForwardingFailure(forwards, declared, suffixes, listeners, uint16(port)); len(missing) != 0 {
		return missing
	}
	return nil
}

// ObserveDnsmasqPFAddressSets returns complete membership snapshots only
// while the exact include is loaded and the owned PF aliases and their native
// expiry jobs still match. PF exposes no DNS TTL or member deadline.
func ObserveDnsmasqPFAddressSets(ctx context.Context, plan DnsmasqPFPlan, sequence uint64) ([]domain.DNSAddressSet, error) {
	if sequence == 0 {
		return nil, ErrDnsmasqPF
	}
	before, err := readDnsmasqPFNative(ctx, plan, true)
	if err != nil {
		return nil, err
	}
	result := make([]domain.DNSAddressSet, 0, len(plan.aliases)*2)
	for _, alias := range plan.aliases {
		stamp := time.Now().UTC()
		show, err := query(ctx, "/sbin/pfctl", "-t", alias.Name, "-T", "show")
		if err != nil {
			return nil, fmt.Errorf("%w: native alias readback unavailable", ErrDnsmasqPF)
		}
		sets, err := decodeDnsmasqPFTable(show, plan, alias, sequence, stamp)
		if err != nil {
			return nil, err
		}
		result = append(result, sets...)
	}
	after, err := readDnsmasqPFNative(ctx, plan, true)
	if err != nil {
		return nil, err
	}
	if before != after || len(result) > 0 && !time.Now().Before(result[0].FreshUntil) {
		return nil, fmt.Errorf("%w: native DNS evidence changed during observation", ErrDnsmasqPF)
	}
	return result, nil
}

func readDnsmasqPFNative(ctx context.Context, plan DnsmasqPFPlan, requireActive bool) (DnsmasqPFPreparation, error) {
	declared, err := readDnsmasqPFDeclarations(ctx, plan)
	if err != nil {
		return DnsmasqPFPreparation{}, err
	}
	return declared.readResolver(ctx, plan, requireActive)
}

type dnsmasqPFDeclarations struct {
	prepared DnsmasqPFPreparation
	include  []byte
	latest   time.Time
	tables   string
	missing  []string
}

func (d dnsmasqPFDeclarations) aliasesDetached(plan DnsmasqPFPlan, requireEmpty bool) bool {
	if len(d.missing) != 0 {
		plan.aliases = slices.DeleteFunc(slices.Clone(plan.aliases), func(alias DnsmasqPFAlias) bool {
			return slices.Contains(d.missing, alias.Name)
		})
	}
	return len(plan.aliases) == 0 || dnsmasqPFAliasesDetached(plan, d.tables, requireEmpty)
}

func (d dnsmasqPFDeclarations) readResolver(ctx context.Context, plan DnsmasqPFPlan, requireActive bool) (DnsmasqPFPreparation, error) {
	owner, startedAt, err := runningDnsmasqPF(ctx)
	if err != nil || requireActive && (!bytes.Equal(d.include, plan.fragment) || !startedAt.After(d.latest)) {
		return DnsmasqPFPreparation{}, fmt.Errorf("%w: resolver has not proven the scoped configuration is loaded", ErrDnsmasqPF)
	}
	p := d.prepared
	p.BaselineSHA256 = dnsmasqPFDigest([]byte(p.ExternalSHA256 + "\x00" + p.CurrentIncludeSHA256 + "\x00" + owner + "\x00" + startedAt.UTC().Format(time.RFC3339Nano)))
	return p, nil
}

func readDnsmasqPFDeclarations(ctx context.Context, plan DnsmasqPFPlan) (dnsmasqPFDeclarations, error) {
	return readDnsmasqPFDeclarationsWithAliases(ctx, plan, dnsmasqPFAliasRead{})
}

func readDnsmasqPFDeclarationsWithAliases(ctx context.Context, plan DnsmasqPFPlan, mode dnsmasqPFAliasRead) (dnsmasqPFDeclarations, error) {
	var empty dnsmasqPFDeclarations
	if ctx == nil || len(plan.fragment) == 0 || !validDnsmasqPFBinding(plan.binding) {
		return empty, ErrDnsmasqPF
	}
	jailed, err := unix.SysctlUint32("security.jail.jailed")
	if err != nil || jailed != 0 {
		return empty, fmt.Errorf("%w: native root network domain required", ErrDnsmasqPF)
	}
	platform, pErr := query(ctx, "/usr/local/sbin/opnsense-version")
	version, ok := systemVersion(platform)
	kernel, kErr := query(ctx, "/bin/freebsd-version", "-k")
	resolver, rErr := query(ctx, dnsmasqPFBinary, "--version")
	installed, pkgErr := query(ctx, "/usr/local/sbin/pkg", "query", "%n:%v", "dnsmasq")
	if pErr != nil || !ok || !supportedOPNsenseVersion(version) || kErr != nil || strings.TrimSpace(kernel) != "14.3-RELEASE-p16" || rErr != nil ||
		pkgErr != nil || !pinnedDnsmasqPFVersion(installed, resolver) || tokenCapability(resolver, "Compile time options:", "ipset", "no-ipset") != featureAvailable ||
		dnsmasqAliasModel() != featureAvailable {
		return empty, fmt.Errorf("%w: unsupported native resolver build", ErrDnsmasqPF)
	}
	files, latestChange, err := readDnsmasqPFFiles()
	if err != nil {
		return empty, fmt.Errorf("read native DNS declarations: %w", err)
	}
	if err := validateDnsmasqPFConfig(plan, files); err != nil {
		return empty, err
	}
	config, _, err := readDnsmasqPFFile("/conf/config.xml", 16<<20)
	if err != nil {
		return empty, fmt.Errorf("read native aliases: %w", err)
	}
	defer clear(config)
	switch state, err := query(ctx, "/sbin/pfctl", "-s", "info"); {
	case err != nil || !strings.HasPrefix(strings.TrimSpace(state), "Status: Enabled"):
		return empty, fmt.Errorf("%w: active PF is required", ErrDnsmasqPF)
	}
	cron, err := query(ctx, "/usr/bin/crontab", "-l")
	if err != nil {
		return empty, fmt.Errorf("%w: system alias pruning is unavailable", ErrDnsmasqPF)
	}
	if active, err := query(ctx, "/usr/bin/pgrep", "-x", "cron"); err != nil || strings.TrimSpace(active) == "" {
		return empty, fmt.Errorf("%w: system alias pruning is inactive", ErrDnsmasqPF)
	}
	tables, err := query(ctx, "/sbin/pfctl", "-vvsT")
	if err != nil {
		return empty, fmt.Errorf("%w: active PF table inventory is unavailable", ErrDnsmasqPF)
	}
	aliases, err := inspectDnsmasqPFAliases(plan, config, []byte(cron), tables, mode)
	if err != nil {
		return empty, err
	}
	path := plan.IncludePath()
	pins := make(map[string]string, len(files)+2)
	for file, content := range files {
		if file != path {
			pins[file] = dnsmasqPFDigest(content)
		}
	}
	pins["resolver_package"] = strings.TrimSpace(installed)
	if len(mode.exclude) == 0 && len(aliases.missing) == 0 {
		// Keep the existing resolver fingerprint for preparations that
		// pointed only to pre-existing tables.
		var declarations struct {
			Aliases struct {
				Raw []byte `xml:",innerxml"`
			} `xml:"OPNsense>Firewall>Alias"`
		}
		if err := xml.Unmarshal(config, &declarations); err != nil || len(declarations.Aliases.Raw) == 0 {
			return empty, ErrDnsmasqPF
		}
		pins["aliases"] = dnsmasqPFDigest(declarations.Aliases.Raw)
		pins["cron"] = dnsmasqPFDigest([]byte(cron))
	} else {
		// Exclude the approved new declarations from their own baseline.
		// The exact alias and its generated cron entry are verified above.
		pins["aliases"] = aliases.digest
	}
	encoded, _ := json.Marshal(pins)
	p := DnsmasqPFPreparation{CandidateIncludeSHA256: dnsmasqPFDigest(plan.fragment), ExternalSHA256: dnsmasqPFDigest(encoded)}
	if content, ok := files[path]; ok {
		p.CurrentIncludeSHA256 = dnsmasqPFDigest(content)
	}
	return dnsmasqPFDeclarations{prepared: p, include: files[path], latest: latestChange, tables: tables, missing: aliases.missing}, nil
}

func pinnedDnsmasqPFVersion(installed, resolver string) bool {
	switch strings.TrimSpace(installed) {
	case "dnsmasq:2.92_2,1":
		return strings.HasPrefix(resolver, "Dnsmasq version 2.92 ")
	case "dnsmasq:2.93,1":
		return strings.HasPrefix(resolver, "Dnsmasq version 2.93 ")
	default:
		return false
	}
}

func readDnsmasqPFFiles() (map[string][]byte, time.Time, error) {
	paths := []string{dnsmasqPFConfig}
	includeDirectory := strings.TrimSuffix(dnsmasqPFIncludes, "/")
	var before unix.Stat_t
	if unix.Lstat(includeDirectory, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFDIR || before.Uid != 0 || before.Mode&0022 != 0 {
		return nil, time.Time{}, ErrDnsmasqPF
	}
	entries, err := os.ReadDir(includeDirectory)
	if err != nil || len(entries) > 128 {
		return nil, time.Time{}, ErrDnsmasqPF
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, ".conf") && !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "#") {
			paths = append(paths, dnsmasqPFIncludes+name)
		}
	}
	files := make(map[string][]byte, len(paths))
	var latest time.Time
	total := 0
	for i := 0; i < len(paths); i++ {
		path := paths[i]
		raw, stamp, err := readDnsmasqPFFile(path, dnsmasqPFMaxConfig)
		if err != nil {
			return nil, time.Time{}, err
		}
		files[path] = raw
		total += len(raw)
		if total > 8*dnsmasqPFMaxConfig {
			return nil, time.Time{}, ErrDnsmasqPF
		}
		if stamp.After(latest) {
			latest = stamp
		}
		if i == 0 {
			for _, setting := range dnsmasqPFSettings(raw) {
				if setting.key == "conf-file" && setting.value == dnsmasqPFTrustAnchors {
					paths = append(paths, dnsmasqPFTrustAnchors)
					break
				}
			}
		}
	}
	var after unix.Stat_t
	if unix.Lstat(includeDirectory, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return nil, time.Time{}, ErrDnsmasqPF
	}
	return files, latest, nil
}

func readDnsmasqPFFile(path string, limit int) ([]byte, time.Time, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, time.Time{}, ErrDnsmasqPF
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var identity unix.Stat_t
	if unix.Fstat(fd, &identity) != nil || identity.Mode&unix.S_IFMT != unix.S_IFREG || identity.Mode&0022 != 0 || !dnsmasqPFNativeFileOwner(path, identity.Uid) || identity.Nlink != 1 ||
		identity.Size < 0 || identity.Size > int64(limit) {
		return nil, time.Time{}, ErrDnsmasqPF
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	var after unix.Stat_t
	if err != nil || unix.Fstat(fd, &after) != nil || int64(len(data)) != identity.Size || identity.Ino != after.Ino || identity.Size != after.Size ||
		identity.Mtim != after.Mtim || identity.Ctim != after.Ctim {
		return nil, time.Time{}, ErrDnsmasqPF
	}
	return data, time.Unix(identity.Mtim.Sec, identity.Mtim.Nsec), nil
}

func dnsmasqPFNativeFileOwner(path string, uid uint32) bool {
	// These two files are written by fixed native service accounts on the
	// pinned image. The resolver declarations and includes remain root-only.
	return uid == 0 || path == "/conf/config.xml" && uid == 789 || path == dnsmasqPFPID && uid == 65534 ||
		(path == unboundPFConfig || path == unboundPFForwards) && uid == 59
}

func runningDnsmasqPF(ctx context.Context) (string, time.Time, error) {
	raw, _, err := readDnsmasqPFFile(dnsmasqPFPID, 32)
	pid := strings.TrimSpace(string(raw))
	value, parseErr := strconv.ParseUint(pid, 10, 32)
	if err != nil || parseErr != nil || value < 2 || strconv.FormatUint(value, 10) != pid {
		return "", time.Time{}, ErrDnsmasqPF
	}
	command, err := query(ctx, "/bin/ps", "-ww", "-p", pid, "-o", "ppid=", "-o", "uid=", "-o", "command=")
	if err != nil || strings.Join(strings.Fields(command), " ") != "1 65534 "+dnsmasqPFBinary+" -x "+dnsmasqPFPID+" -C "+dnsmasqPFConfig {
		return "", time.Time{}, ErrDnsmasqPF
	}
	binary, err := query(ctx, "/usr/bin/procstat", "-hb", pid)
	fields := strings.Fields(binary)
	if err != nil || len(fields) != 4 || fields[0] != pid || fields[1] != "dnsmasq" || fields[3] != dnsmasqPFBinary {
		return "", time.Time{}, ErrDnsmasqPF
	}
	start, err := query(ctx, "/bin/ps", "-p", pid, "-o", "lstart=")
	stamp, parseErr := time.ParseInLocation(time.ANSIC, strings.TrimSpace(start), time.Local)
	if err != nil || parseErr != nil || stamp.After(time.Now()) {
		return "", time.Time{}, ErrDnsmasqPF
	}
	return pid, stamp, nil
}
