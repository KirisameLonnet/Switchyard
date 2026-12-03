//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

// LinuxForwardingProbe selects the tuple and local ingress to read. No
// selected table, route, gateway or candidate interface is provided by it.
type LinuxForwardingProbe struct {
	Source      netip.Addr `json:"source"`
	Destination netip.Addr `json:"destination"`
	Ingress     string     `json:"ingress"`
}

// LinuxMeshForwarding declares the locally managed nftables tables and
// mark field. Reported paths still describe the unmarked native FIB only.
type LinuxMeshForwarding struct {
	Tables []string             `json:"tables"`
	Pool   domain.LinuxMeshPool `json:"pool"`
}

var errNativeForwarding = errors.New("cannot prove unmodified native forwarding")

func collectLinuxForwarding(ctx context.Context, probes []LinuxForwardingProbe) []nativeForwardingSample {
	return collectLinuxForwardingWithOwner(ctx, probes, nil)
}

func collectLinuxForwardingWithOwner(ctx context.Context, probes []LinuxForwardingProbe, owner *LinuxMeshForwarding) []nativeForwardingSample {
	if len(probes) == 0 || len(probes) > domain.MaxInventoryForwardingSamples {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var result []nativeForwardingSample
	err := inventory.ObserveStableLocalRouting(ctx, func() error {
		before, err := linuxForwardingBoundary(ctx, owner)
		if err != nil {
			return err
		}
		for _, probe := range probes {
			if !probe.Source.IsGlobalUnicast() || !probe.Destination.IsGlobalUnicast() || probe.Source.Is4In6() || probe.Destination.Is4In6() ||
				probe.Source.BitLen() != probe.Destination.BitLen() || probe.Source == probe.Destination {
				continue
			}
			iface, err := net.InterfaceByName(probe.Ingress)
			if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			family := "ipv4"
			if probe.Source.Is6() {
				family = "ipv6"
			}
			if slices.ContainsFunc(before.rules, func(rule inventory.LinuxRuleObservation) bool {
				return rule.Family == family && rule.IsIngressLookup() && rule.IngressInterface == iface.Name
			}) {
				continue
			}
			if !linuxForwardingEnabled(probe, iface.Name) {
				continue
			}
			index := uint32(iface.Index)
			found, err := inventory.QueryLocalFIB(ctx, inventory.LocalFIBQuery{Source: probe.Source, Destination: probe.Destination,
				IngressIfIndex: index, ExpectedTable: 254, ExpectedIfIndex: index})
			if err != nil || found.Status == inventory.LocalFIBUnknown || found.Route.Table != 254 || found.Route.OutputIfIndex == 0 {
				continue
			}
			out, err := net.InterfaceByIndex(int(found.Route.OutputIfIndex))
			if err != nil || out.Flags&net.FlagUp == 0 || out.Flags&net.FlagLoopback != 0 {
				continue
			}
			facts, _ := json.Marshal(struct {
				Native string
				Probe  LinuxForwardingProbe
				Route  inventory.LocalRoute
			}{before.digest, probe, found.Route})
			hash := sha256.Sum256(facts)
			result = append(result, nativeForwardingSample{source: index, outgoing: uint32(out.Index),
				sample: domain.InventoryForwardingSample{Source: probe.Source, Destination: probe.Destination, Table: found.Route.Table,
					Prefix: found.Route.Destination, Gateway: found.Route.Gateway, NativeSHA256: hex.EncodeToString(hash[:]), Model: domain.InventoryForwardingLinuxModel}})
		}
		after, err := linuxForwardingBoundary(ctx, owner)
		if err != nil || before.digest != after.digest {
			return errNativeForwarding
		}
		return nil
	})
	if err != nil {
		return nil
	}
	return result
}

type linuxForwardingSnapshot struct {
	digest string
	rules  []inventory.LinuxRuleObservation
}

// The collector accepts only known transparent packet processing. An ingress
// lookup outside the mesh pool is compatible with probes on other interfaces.
func linuxForwardingBoundary(ctx context.Context, owner *LinuxMeshForwarding) (linuxForwardingSnapshot, error) {
	var snapshot linuxForwardingSnapshot
	for _, file := range []string{"/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"} {
		raw, err := os.ReadFile(file)
		if err != nil && !errors.Is(err, os.ErrNotExist) || len(bytes.TrimSpace(raw)) != 0 {
			return snapshot, errNativeForwarding
		}
	}
	ruleset, err := linuxForwardingRuleset(ctx, owner)
	if err != nil {
		return snapshot, err
	}
	qdisc, err := runForwardProbe(ctx, "tc", "-j", "qdisc", "show")
	var schedulers []struct {
		Kind string `json:"kind"`
	}
	if err != nil || json.Unmarshal(qdisc, &schedulers) != nil || schedulers == nil {
		return snapshot, errNativeForwarding
	}
	for _, scheduler := range schedulers {
		if !slices.Contains([]string{"noqueue", "mq", "fq", "fq_codel", "pfifo_fast"}, scheduler.Kind) {
			return snapshot, errNativeForwarding
		}
	}
	links, err := runForwardProbe(ctx, "ip", "-j", "-d", "link", "show")
	var devices []map[string]json.RawMessage
	if err != nil || json.Unmarshal(links, &devices) != nil || len(devices) == 0 {
		return snapshot, errNativeForwarding
	}
	for _, device := range devices {
		if device["xdp"] != nil || device["master"] != nil {
			return snapshot, errNativeForwarding
		}
	}
	hash := sha256.New()
	for _, data := range [][]byte{ruleset, qdisc, links} {
		_, _ = hash.Write(data)
	}
	for _, family := range []string{"-4", "-6"} {
		raw, err := runForwardProbe(ctx, "ip", "-j", family, "rule", "show")
		if err != nil || owner == nil && !defaultNativeRPDB(raw, family == "-4") {
			return snapshot, errNativeForwarding
		}
		_, _ = hash.Write(raw)
	}
	if owner != nil {
		rules, err := inventory.ObserveLocalRules(ctx)
		if err != nil || !ownedMeshRPDB(rules.Rules, owner.Pool) {
			return snapshot, errNativeForwarding
		}
		snapshot.rules = rules.Rules
	}
	snapshot.digest = hex.EncodeToString(hash.Sum(nil))
	return snapshot, nil
}

func linuxForwardingRuleset(ctx context.Context, owner *LinuxMeshForwarding) ([]byte, error) {
	if owner != nil {
		if !owner.Pool.Valid() || len(owner.Tables) == 0 || len(owner.Tables) > 2 || slices.Contains(owner.Tables, "") {
			return nil, errNativeForwarding
		}
		return meshReturnFilter(ctx, owner.Tables...)
	}
	raw, err := runForwardProbe(ctx, "nft", "-j", "-t", "list", "ruleset")
	var nft struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err != nil || json.Unmarshal(raw, &nft) != nil || len(nft.NFTables) != 1 ||
		len(nft.NFTables[0]) != 1 || len(nft.NFTables[0]["metainfo"]) == 0 {
		return nil, errNativeForwarding
	}
	return raw, nil
}

func ownedMeshRPDB(rules []inventory.LinuxRuleObservation, pool domain.LinuxMeshPool) bool {
	seen := make(map[string]map[uint32]bool)
	for _, rule := range rules {
		if rule.Family == "unknown" && slices.Equal(rule.Diagnostics, []string{"unsupported-family"}) &&
			rule.Selector == "any" && rule.Action == "lookup" && rule.MarkMask == nil && rule.MarkValue == nil {
			continue // Kernel non-IP table lookups do not select the measured IP packets.
		}
		if rule.Family != "ipv4" && rule.Family != "ipv6" {
			return false
		}
		priority := uint32(0)
		if rule.Priority != nil {
			priority = *rule.Priority
		} else if !slices.Equal(rule.Diagnostics, []string{"missing-priority"}) {
			return false
		}
		if seen[rule.Family] == nil {
			seen[rule.Family] = make(map[uint32]bool)
		}
		if seen[rule.Family][priority] {
			return false
		}
		seen[rule.Family][priority] = true
		if rule.Selector == "any" && rule.Action == "lookup" && rule.Table != nil &&
			(priority == 0 && *rule.Table == 255 && (rule.Priority == nil || !rule.Unsupported) ||
				!rule.Unsupported && (priority == 32766 && *rule.Table == 254 || priority == 32767 && *rule.Table == 253 && rule.Family == "ipv4")) {
			continue
		}
		if rule.IsIngressLookup() && priority != 0 && priority != 32766 && priority != 32767 &&
			(priority < pool.PriorityFirst || priority-pool.PriorityFirst >= 2*pool.Slots) &&
			(*rule.Table < pool.TableFirst || *rule.Table-pool.TableFirst >= pool.Slots) {
			continue
		}
		if rule.Priority == nil || rule.Unsupported || rule.Protocol == nil || *rule.Protocol != domain.LinuxMeshRouteProtocol ||
			rule.Selector != "mark" || rule.MarkMask == nil || *rule.MarkMask != pool.MarkMask || rule.MarkValue == nil || priority < pool.PriorityFirst {
			return false
		}
		slot, ok := pool.Slot((priority - pool.PriorityFirst) / 2)
		if !ok || *rule.MarkValue != slot.Mark || !(priority == slot.LookupPriority && rule.Action == "lookup" && rule.Table != nil && *rule.Table == slot.Table ||
			priority == slot.TerminalPriority && rule.Action == "unreachable") {
			return false
		}
	}
	return seen["ipv4"][0] && seen["ipv4"][32766] && seen["ipv4"][32767] && seen["ipv6"][0] && seen["ipv6"][32766]
}

func defaultNativeRPDB(raw []byte, ipv4 bool) bool {
	var rows []map[string]json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || ipv4 && len(rows) != 3 || !ipv4 && len(rows) != 2 {
		return false
	}
	wantTables := []string{`"local"`, `"main"`, `"default"`}
	wantPriorities := []string{"0", "32766", "32767"}
	for i, row := range rows {
		if string(row["table"]) != wantTables[i] || string(row["priority"]) != wantPriorities[i] || string(row["src"]) != `"all"` {
			return false
		}
		for key, value := range row {
			if key != "table" && key != "priority" && key != "src" && (key != "protocol" || string(value) != `"kernel"`) {
				return false
			}
		}
	}
	return true
}

func linuxForwardingEnabled(probe LinuxForwardingProbe, iface string) bool {
	if strings.ContainsAny(iface, "/\x00") || iface == "." || iface == ".." {
		return false
	}
	isValue := func(path, expected string) bool {
		raw, err := os.ReadFile("/proc/sys/net/" + path)
		return err == nil && strings.TrimSpace(string(raw)) == expected
	}
	if probe.Source.Is4() {
		return isValue("ipv4/ip_forward", "1") && isValue("ipv4/conf/"+iface+"/forwarding", "1") &&
			isValue("ipv4/conf/all/rp_filter", "0") && isValue("ipv4/conf/"+iface+"/rp_filter", "0")
	}
	return isValue("ipv6/conf/all/forwarding", "1") && isValue("ipv6/conf/"+iface+"/forwarding", "1")
}

func runForwardProbe(ctx context.Context, name string, args ...string) ([]byte, error) {
	var path string
	for _, prefix := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"} {
		info, err := os.Stat(prefix + name)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			path = prefix + name
			break
		}
	}
	if path == "" {
		return nil, errNativeForwarding
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	output, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, errNativeForwarding
	}
	raw, err := io.ReadAll(io.LimitReader(output, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		_ = cmd.Process.Kill()
	}
	if cmd.Wait() != nil || err != nil || len(raw) == 0 || len(raw) > 1<<20 {
		return nil, errNativeForwarding
	}
	return raw, nil
}
