//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

// linuxNode drives one Linux or OpenWrt node through the production linuxnft
// routed transaction path. The only things this tool creates by hand are what
// a real node's registration provides: the owned chains, the hook chains with
// their unconditional jump, and the per-egress ip rules and routes.
type linuxNode struct {
	p       profile
	nft     string
	version string
	lease   linuxnft.RoutedLease
	state   *nodeState
	sizes   listSizes
}

// nodeState is persisted between invocations so a later `replace` sees the
// base digests and batch identifiers of the installed program.
type nodeState struct {
	ForwardBase string `json:"forwardingBase"`
	PreBase     string `json:"preroutingBase"`
	Version     string `json:"installedVersion,omitempty"`
	Batch       string `json:"activationBatch,omitempty"`
}

func statePath(p profile) string { return "/tmp/policylab-" + p.Name + ".json" }

func findNFT() (string, error) {
	for _, path := range []string{"/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft"} {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", errors.New("nft not found")
}

func runCmd(name string, stdin string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func newLinuxNode(profileName string, sizes listSizes) (*linuxNode, error) {
	p, ok := profiles()[profileName]
	if !ok {
		return nil, fmt.Errorf("unknown profile %q", profileName)
	}
	nft, err := findNFT()
	if err != nil {
		return nil, err
	}
	out, err := runCmd(nft, "", "--version")
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(out)
	if len(fields) < 2 {
		return nil, errors.New("cannot read the nft version")
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &ns); err != nil {
		return nil, err
	}
	n := &linuxNode{p: p, nft: nft, version: strings.TrimPrefix(fields[1], "v"), sizes: sizes, state: &nodeState{}}
	base := linuxnft.BlockLease{TenantID: labTenant, NodeID: labNode, Namespace: labNS, Device: uint64(ns.Dev), Inode: ns.Ino, Table: p.Table}
	n.lease.Forwarding = base
	n.lease.Forwarding.LeaseID, n.lease.Forwarding.Chain, n.lease.Forwarding.HookChain, n.lease.Forwarding.Priority =
		forwardLease, "swy_"+forwardLease, p.HookForward, -10
	n.lease.Prerouting = base
	n.lease.Prerouting.LeaseID, n.lease.Prerouting.Chain, n.lease.Prerouting.HookChain, n.lease.Prerouting.Priority =
		forwardLease+"_cls", "swy_"+forwardLease+"_cls", p.HookPrerouting, -150
	if raw, err := os.ReadFile(statePath(p)); err == nil {
		_ = json.Unmarshal(raw, n.state)
	}
	return n, nil
}

func (n *linuxNode) save() error {
	raw, _ := json.Marshal(n.state)
	return os.WriteFile(statePath(n.p), raw, 0o600)
}

func (n *linuxNode) nftScript(script string) error {
	_, err := runCmd(n.nft, script, "-f", "-")
	return err
}

func (n *linuxNode) chainDigest(chain string, numeric bool) (string, error) {
	args := []string{"-j"}
	if numeric {
		args = append(args, "-p")
	}
	args = append(args, "--", "list", "chain", "inet", n.p.Table, chain)
	out, err := runCmd(n.nft, "", args...)
	if err != nil {
		return "", err
	}
	// runNFT drops stderr; only stdout feeds the digest.
	cmd := exec.Command(n.nft, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin"}
	raw, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, out)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// setup creates the owned and hook chains the leases describe, then records
// the neutral base digests the compiled program must name.
func (n *linuxNode) setup() error {
	t := n.p.Table
	fwd, pre := "swy_"+forwardLease, "swy_"+forwardLease+"_cls"
	script := fmt.Sprintf(`add table inet %[1]s
add chain inet %[1]s %[2]s { comment "switchyard:%[3]s"; }
add chain inet %[1]s %[4]s { comment "switchyard:%[3]s_cls"; }
add chain inet %[1]s %[5]s { type filter hook forward priority -10; policy accept; }
add chain inet %[1]s %[6]s { type filter hook prerouting priority -150; policy accept; }
add rule inet %[1]s %[5]s jump %[2]s
add rule inet %[1]s %[6]s jump %[4]s
`, t, fwd, forwardLease, pre, n.p.HookForward, n.p.HookPrerouting)
	if err := n.nftScript(script); err != nil {
		return err
	}
	// The compiled Linux program reads the chains with -p (numeric protocols),
	// the OpenWrt program without; the digest follows the same rule.
	numeric := n.p.Compile == "linux"
	var err error
	if n.state.ForwardBase, err = n.chainDigest(fwd, numeric); err != nil {
		return err
	}
	if n.state.PreBase, err = n.chainDigest(pre, numeric); err != nil {
		return err
	}
	n.state.Version, n.state.Batch = "", ""
	return n.save()
}

func (n *linuxNode) program(version string) (domain.LinuxRoutedProgram, error) {
	lists, err := buildLists(version, n.sizes)
	if err != nil {
		return domain.LinuxRoutedProgram{}, err
	}
	program, err := compileProgram(n.p, lists, n.version, n.state.ForwardBase, n.state.PreBase)
	if err != nil {
		return program, err
	}
	// The OpenWrt compiler names the fw4 table; the lab profile may relocate it.
	if program.Forwarding.Table != n.p.Table {
		program.Forwarding.Table, program.Prerouting.Table = n.p.Table, n.p.Table
	}
	return program, nil
}

func batchID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

// install walks the production first-install sequence: neutral base, drop-only
// protection, then the atomic move to the complete program.
func (n *linuxNode) install(version string) error {
	program, err := n.program(version)
	if err != nil {
		return fmt.Errorf("compile: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	expiry := time.Now().Add(10 * time.Minute)
	hold := batchID("hold-" + version + "-" + strconv.FormatInt(time.Now().UnixNano(), 10))
	act := batchID("act-" + version + "-" + strconv.FormatInt(time.Now().UnixNano(), 10))
	if _, err := linuxnft.PrepareRoutedProtection(ctx, n.nft, labTenant, n.lease, program); err != nil {
		return fmt.Errorf("prepare protection: %w", err)
	}
	observed, err := linuxnft.ObserveRouted(ctx, n.nft, labTenant, n.lease, program)
	if err != nil {
		return fmt.Errorf("observe neutral: %w", err)
	}
	if _, err := linuxnft.ActivateRoutedProtection(ctx, n.nft, labTenant, n.lease, program, observed, expiry, hold); err != nil {
		return fmt.Errorf("activate protection: %w", err)
	}
	held, err := linuxnft.ObserveRoutedProtection(ctx, n.nft, labTenant, n.lease, program, hold)
	if err != nil {
		return fmt.Errorf("observe protection: %w", err)
	}
	if _, err := linuxnft.ActivateRoutedStage(ctx, n.nft, labTenant, n.lease, program, hold, act, held, expiry); err != nil {
		return fmt.Errorf("activate stage: %w", err)
	}
	n.state.Version, n.state.Batch = version, act
	return n.save()
}

// replace swaps the installed program for another list version in one native
// batch that holds both chains and every owned set.
func (n *linuxNode) replace(to string) (time.Duration, error) {
	from, err := n.program(n.state.Version)
	if err != nil {
		return 0, err
	}
	target, err := n.program(to)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	next := batchID("act-" + to + "-" + strconv.FormatInt(time.Now().UnixNano(), 10))
	before := linuxnft.ActiveRoutedStagePair(from, n.state.Batch)
	after := linuxnft.ActiveRoutedStagePair(target, next)
	expected, err := linuxnft.ObserveRoutedStagePair(ctx, n.nft, labTenant, n.lease, before)
	if err != nil {
		return 0, fmt.Errorf("observe installed pair: %w", err)
	}
	start := time.Now()
	if _, err := linuxnft.ReplaceRoutedStagePair(ctx, n.nft, labTenant, n.lease, before, after, expected,
		time.Now().Add(10*time.Minute), false, false); err != nil {
		return 0, fmt.Errorf("replace pair: %w", err)
	}
	elapsed := time.Since(start)
	n.state.Version, n.state.Batch = to, next
	return elapsed, n.save()
}

// routes installs, or removes, the ip rules and per-egress default routes the
// selected marks need. A real node gets these from the mesh route install.
func (n *linuxNode) routes(up bool) error {
	for _, key := range egressOrder {
		slot, exit := egressSlots[key], n.p.Exits[key]
		table := strconv.FormatUint(uint64(slot.Table), 10)
		mark := fmt.Sprintf("0x%x/0x%x", slot.Mark, slot.Mask)
		lookup := strconv.FormatUint(uint64(slot.LookupPriority), 10)
		terminal := strconv.FormatUint(uint64(slot.TerminalPriority), 10)
		if up {
			if _, err := runCmd("ip", "", "rule", "add", "priority", lookup, "fwmark", mark, "lookup", table); err != nil {
				return err
			}
			if _, err := runCmd("ip", "", "rule", "add", "priority", terminal, "fwmark", mark, "unreachable"); err != nil {
				return err
			}
			if _, err := runCmd("ip", "", "route", "add", "default", "via", exit.Gateway.String(), "dev", exit.Interface, "table", table); err != nil {
				return err
			}
			continue
		}
		_, _ = runCmd("ip", "", "rule", "del", "priority", lookup)
		_, _ = runCmd("ip", "", "rule", "del", "priority", terminal)
		_, _ = runCmd("ip", "", "route", "flush", "table", table)
	}
	return nil
}

type setCount struct {
	Name     string `json:"name"`
	Elements int    `json:"elements"`
}

type nodeReport struct {
	Profile         string     `json:"profile"`
	Version         string     `json:"installedVersion"`
	NFT             string     `json:"nft"`
	ForwardRules    int        `json:"forwardChainRules"`
	PreroutingRules int        `json:"preroutingChainRules"`
	OwnedRules      int        `json:"ownedRulesTotal"`
	Sets            []setCount `json:"sets"`
	SetElements     int        `json:"setElementsTotal"`
	RulesetLines    int        `json:"rulesetTextLines"`
	DeclaredPrefix  int        `json:"declaredPrefixes"`
}

// report counts the owned rules and set members straight from the kernel.
func (n *linuxNode) report(declared int) (nodeReport, error) {
	r := nodeReport{Profile: n.p.Name, Version: n.state.Version, NFT: n.version, DeclaredPrefix: declared}
	out, err := runCmd(n.nft, "", "-j", "list", "table", "inet", n.p.Table)
	if err != nil {
		return r, err
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return r, err
	}
	owned := map[string]*int{"swy_" + forwardLease: &r.ForwardRules, "swy_" + forwardLease + "_cls": &r.PreroutingRules}
	for _, entry := range doc.Nftables {
		if raw, ok := entry["rule"]; ok {
			var rule struct {
				Chain string `json:"chain"`
			}
			if json.Unmarshal(raw, &rule) == nil {
				if counter, hit := owned[rule.Chain]; hit {
					*counter++
				}
			}
		}
		if raw, ok := entry["set"]; ok {
			var set struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			}
			if json.Unmarshal(raw, &set) == nil && strings.HasPrefix(set.Name, "sy_set_") {
				r.Sets = append(r.Sets, setCount{Name: set.Name, Elements: len(set.Elem)})
				r.SetElements += len(set.Elem)
			}
		}
	}
	slices.SortFunc(r.Sets, func(a, b setCount) int { return strings.Compare(a.Name, b.Name) })
	r.OwnedRules = r.ForwardRules + r.PreroutingRules
	if text, err := runCmd(n.nft, "", "list", "chain", "inet", n.p.Table, "swy_"+forwardLease); err == nil {
		r.RulesetLines = strings.Count(text, "\n")
	}
	return r, nil
}

// clear removes everything setup, install and routes created.
func (n *linuxNode) clear() error {
	t := n.p.Table
	fwd, pre := "swy_"+forwardLease, "swy_"+forwardLease+"_cls"
	_ = n.routes(false)
	var sets []string
	if out, err := runCmd(n.nft, "", "-j", "list", "sets", "inet"); err == nil {
		var doc struct {
			Nftables []map[string]json.RawMessage `json:"nftables"`
		}
		if json.Unmarshal([]byte(out), &doc) == nil {
			for _, entry := range doc.Nftables {
				if raw, ok := entry["set"]; ok {
					var set struct {
						Name, Table string
					}
					if json.Unmarshal(raw, &set) == nil && set.Table == t && strings.HasPrefix(set.Name, "sy_set_") {
						sets = append(sets, set.Name)
					}
				}
			}
		}
	}
	script := fmt.Sprintf("flush chain inet %[1]s %[2]s\nflush chain inet %[1]s %[3]s\nflush chain inet %[1]s %[4]s\nflush chain inet %[1]s %[5]s\n",
		t, n.p.HookForward, n.p.HookPrerouting, fwd, pre)
	for _, set := range sets {
		script += fmt.Sprintf("delete set inet %s %s\n", t, set)
	}
	script += fmt.Sprintf("delete chain inet %[1]s %[2]s\ndelete chain inet %[1]s %[3]s\ndelete chain inet %[1]s %[4]s\ndelete chain inet %[1]s %[5]s\n",
		t, n.p.HookForward, n.p.HookPrerouting, fwd, pre)
	if err := n.nftScript(script); err != nil {
		return err
	}
	if n.p.Table != "fw4" {
		_, _ = runCmd(n.nft, "", "delete", "table", "inet", t)
	}
	_ = os.Remove(statePath(n.p))
	return nil
}

// runNodeCommand dispatches the commands that act on the local node.
func runNodeCommand(command string, f map[string]string) error {
	sizes, err := parseSizes(f)
	if err != nil {
		return err
	}
	n, err := newLinuxNode(defaultFlag(f, "profile", "openwrt"), sizes)
	if err != nil {
		return err
	}
	switch command {
	case "setup":
		return n.setup()
	case "routes-up":
		return n.routes(true)
	case "routes-down":
		return n.routes(false)
	case "install":
		return n.install(defaultFlag(f, "version", "a"))
	case "replace":
		elapsed, err := n.replace(defaultFlag(f, "to", "b"))
		if err == nil {
			fmt.Printf("replaced to %s in %s\n", n.state.Version, elapsed.Round(time.Millisecond))
		}
		return err
	case "replace-loop":
		count, _ := strconv.Atoi(defaultFlag(f, "count", "10"))
		pause, _ := strconv.Atoi(defaultFlag(f, "pause-ms", "200"))
		if count < 1 || count > 1000 {
			return errors.New("invalid --count")
		}
		for i := 0; i < count; i++ {
			next := "b"
			if n.state.Version == "b" {
				next = "a"
			}
			elapsed, err := n.replace(next)
			if err != nil {
				return fmt.Errorf("replacement %d: %w", i+1, err)
			}
			fmt.Printf("replacement %d -> %s took %s\n", i+1, next, elapsed.Round(time.Millisecond))
			time.Sleep(time.Duration(pause) * time.Millisecond)
		}
		return nil
	case "report":
		declared := 0
		lists, err := buildLists(n.state.Version, sizes)
		if err == nil {
			for _, l := range lists {
				declared += len(l.Prefixes)
			}
		}
		r, err := n.report(declared)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "clear":
		return n.clear()
	}
	return fmt.Errorf("unknown command %q", command)
}
