//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

//go:embed native/policy_filter.php
var policyFilterScript []byte

type policyModelState struct {
	Status         string   `json:"status"`
	Rows           []string `json:"rows,omitempty"`
	GroupDigest    string   `json:"groupSha256,omitempty"`
	ExternalDigest string   `json:"externalSha256,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

type policyModelRequest struct {
	Operation      string                       `json:"operation"`
	Program        domain.OPNsensePolicyProgram `json:"program"`
	Rows           []map[string]string          `json:"rows"`
	ExternalDigest string                       `json:"externalSha256,omitempty"`
	Allowed        []string                     `json:"allowedGroupSha256,omitempty"`
	RestoreRows    []string                     `json:"restoreRows,omitempty"`
}

func policyModel(ctx context.Context, lock *os.File, r policyModelRequest) (policyModelState, error) {
	var empty, state policyModelState
	if ctx == nil || os.Geteuid() != 0 || nativeAssetMismatch("/usr/local/opnsense/scripts/Switchyard/policy_filter.php", policyFilterScript) != "" || nativeAssetMismatch("/usr/local/opnsense/service/conf/actions.d/actions_switchyard.conf", scopedGatewayActions) != "" {
		return empty, ErrPolicy
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > 4<<20 {
		return empty, ErrPolicy
	}
	nonce, discard, err := writeGatewayRequest(raw)
	if err != nil {
		return empty, err
	}
	defer discard()
	output, err := runManagedConfigd(ctx, 35*time.Second, lock, "switchyard", "policy-write", nonce)
	if json.Unmarshal([]byte(output), &state) != nil {
		return empty, errors.Join(ErrPolicy, err)
	}
	if err != nil || state.Status == "conflict" {
		return empty, fmt.Errorf("%w: %s", ErrPolicy, state.Reason)
	}
	return state, nil
}

func RegisterPolicyLease(ctx context.Context, program domain.OPNsensePolicyProgram) error {
	if program.SchemaVersion != domain.OPNsensePolicyVersion || len(program.Model.Sources) == 0 {
		return ErrPolicy
	}
	if err := os.MkdirAll(GatewayJournalDirectory, 0700); err != nil {
		return err
	}
	result, err := policyModel(ctx, nil, policyModelRequest{Operation: "register", Program: program})
	if err != nil {
		return err
	}
	if result.Status != "registered" && result.Status != "already-registered" {
		return ErrPolicy
	}
	return nil
}

// PreparePolicy is read-only with respect to native declarations and PF. The
// vendor model validates the proposed owned rows in memory, then restores them.
func PreparePolicy(ctx context.Context, program domain.OPNsensePolicyProgram) (domain.OPNsensePolicyPreparation, error) {
	return preparePolicy(ctx, program, nil, nil)
}

func PreparePolicyDNS(ctx context.Context, program domain.OPNsensePolicyProgram, previous *domain.OPNsenseDNSPolicy) (domain.OPNsensePolicyPreparation, error) {
	baseline, err := prepareDnsmasqPFTransition(ctx, program, previous)
	if err != nil {
		return domain.OPNsensePolicyPreparation{}, err
	}
	return preparePolicy(ctx, program, nil, &domain.OPNsenseDNSChange{Previous: previous, Native: baseline})
}

func PreparePolicyRemoval(ctx context.Context, program domain.OPNsensePolicyProgram, removal domain.OPNsensePolicyRemoval) (domain.OPNsensePolicyPreparation, error) {
	if !compiler.OPNsensePolicyRemovalMatches(program, removal.Predecessor) {
		return domain.OPNsensePolicyPreparation{}, ErrPolicy
	}
	if _, err := policyActiveRules(ctx, removal.Predecessor); err != nil {
		return domain.OPNsensePolicyPreparation{}, err
	}
	return preparePolicy(ctx, program, &removal, nil)
}

func preparePolicy(ctx context.Context, program domain.OPNsensePolicyProgram, removal *domain.OPNsensePolicyRemoval, dns *domain.OPNsenseDNSChange) (domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	if (program.Model.RemovalOf != "") != (removal != nil) {
		return empty, ErrPolicy
	}
	if dns == nil && (program.DNS != nil || slices.ContainsFunc(program.Rules, func(r domain.OPNsensePolicyRule) bool { return r.DNSAlias != "" })) {
		return empty, ErrPolicy
	}
	before, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: program})
	if err != nil {
		return empty, err
	}
	if _, err := expectedPolicyRules(ctx, program); err != nil {
		return empty, err
	}
	paths, err := observePolicyPaths(ctx, program)
	if err != nil {
		return empty, err
	}
	original, err := readGeneratedRules()
	if err != nil {
		return empty, err
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		return empty, err
	}
	rendered := compiler.RenderOPNsensePolicy(program)
	candidate := append(slices.Clone(original), rendered...)
	if _, err := queryInput(ctx, bytes.NewReader(candidate), "/sbin/pfctl", "-nf", "-"); err != nil {
		return empty, errors.Join(ErrPolicy, err)
	}
	request := policyModelRequest{Operation: "prepare", Program: program, Rows: compiler.OPNsensePolicyRows(program), ExternalDigest: before.ExternalDigest, Allowed: []string{before.GroupDigest}}
	if dns != nil {
		unmanaged, err := policyUnmanagedText(active.expanded, domain.OPNsensePolicyProgram{}, domain.OPNsensePolicyProgram{}, before.Rows)
		if err != nil {
			return empty, err
		}
		for _, row := range request.Rows {
			if tag := row["tag"]; tag != "" && strings.Contains(unmanaged, tag) {
				return empty, fmt.Errorf("%w: reserved DNS rule tag is already in use", ErrPolicy)
			}
		}
	}
	proposed, err := policyModel(ctx, nil, request)
	if err != nil {
		return empty, err
	}
	draft := domain.OPNsensePolicyPreparation{Program: program, Removal: removal}
	protection, err := compiler.OPNsensePolicyProtectionProgram(draft)
	if err != nil {
		return empty, err
	}
	request.Program = protection
	request.Rows = compiler.OPNsensePolicyRows(protection)
	protected, err := policyModel(ctx, nil, request)
	if err != nil {
		return empty, err
	}
	after, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: program})
	if err != nil || !reflect.DeepEqual(before, after) {
		return empty, errors.Join(ErrPolicy, err)
	}
	latest, err := observeActiveRuleSet(ctx)
	if err != nil || latest != active {
		return empty, errors.Join(ErrPolicy, err)
	}
	recheck, err := observePolicyPaths(ctx, program)
	if err != nil || paths != recheck {
		return empty, errors.Join(ErrPolicy, err)
	}
	if dns != nil {
		transition, err := buildDnsmasqPFTransition(program, dns.Previous)
		if err != nil {
			return empty, err
		}
		observed, err := transition.prepare(ctx)
		if err != nil || observed != dns.Native {
			return empty, errors.Join(ErrDnsmasqPF, err)
		}
	}
	unmanaged, err := policyUnmanagedFingerprint(ctx, active.root, program, protection, before.Rows)
	if err != nil {
		return empty, err
	}
	baseline, err := policyBaselineFingerprint(ctx, active)
	if err != nil {
		return empty, err
	}
	prepared := domain.OPNsensePolicyPreparation{SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: program, OriginalRows: before.Rows, Removal: removal, DNS: dns,
		GroupBeforeDigest: before.GroupDigest, CandidateGroupDigest: proposed.GroupDigest, ProtectionGroupDigest: protected.GroupDigest, ExternalModelDigest: before.ExternalDigest,
		NativeUnmanagedDigest: unmanaged, NativeBeforeDigest: hashObservation(active.root), NativeBaselineDigest: baseline,
		NativeCandidateDigest: hashObservation(string(rendered)), PathDigest: paths}
	if !compiler.ValidOPNsensePolicyPreparation(prepared) {
		return empty, ErrPolicy
	}
	return prepared, nil
}

func observePolicyPaths(ctx context.Context, program domain.OPNsensePolicyProgram) (string, error) {
	jailed, jailErr := query(ctx, "/sbin/sysctl", "-n", "security.jail.jailed")
	if jailErr != nil || strings.TrimSpace(jailed) != "0" {
		return "", ErrPolicy
	}
	if os.Geteuid() != 0 || program.Model.SystemVersion != domain.OPNsenseScopedRuleVersion {
		return "", ErrPolicy
	}
	type link struct {
		Device     string
		Index, MTU int
		Addresses  []string
	}
	var links []link
	seen := map[string]bool{}
	add := func(device string, minimum uint32) error {
		iface, err := net.InterfaceByName(device)
		if err != nil || iface.Index <= 0 || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.MTU < int(minimum) {
			return ErrPolicy
		}
		if seen[device] {
			return nil
		}
		seen[device] = true
		addresses, err := iface.Addrs()
		if err != nil {
			return ErrPolicy
		}
		texts := []string{}
		for _, a := range addresses {
			texts = append(texts, a.String())
		}
		slices.Sort(texts)
		links = append(links, link{device, iface.Index, iface.MTU, texts})
		return nil
	}
	var returns []domain.OPNsenseReturnRoute
	for _, s := range program.Model.Sources {
		if err := add(s.Device, 1280); err != nil {
			return "", err
		}
		actual, err := ObserveReturnRoute(ctx, s.Source.Addr())
		if err != nil || actual.Device != s.Device {
			return "", errors.Join(ErrPolicy, err)
		}
		returns = append(returns, actual)
	}
	for _, e := range program.Model.Egresses {
		if err := add(e.Gateway.Device, e.MinimumMTU); err != nil {
			return "", err
		}
		target := e.Gateway.NextHop
		if target.IsLinkLocalUnicast() {
			target = target.WithZone(e.Gateway.Device)
		}
		route, err := nativeRouteTo(ctx, target)
		if err != nil || !route.direct || route.device != e.Gateway.Device {
			return "", ErrPolicy
		}
	}
	raw, err := json.Marshal(struct {
		Model   domain.OPNsensePolicyModel
		Links   []link
		Returns []domain.OPNsenseReturnRoute
	}{program.Model, links, returns})
	if err != nil {
		return "", err
	}
	return hashObservation(string(raw)), nil
}

var policyIdentifier = regexp.MustCompile(` ridentifier [0-9]+$`)

func canonicalPolicyRules(raw string, owned map[string]bool) ([]string, error) {
	result := []string{}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(raw, "\n") {
		if !strings.HasPrefix(line, "pass ") && !strings.HasPrefix(line, "block ") {
			continue
		}
		label := ""
		for id := range owned {
			if strings.Contains(line, `label "`+id+`"`) {
				if label != "" {
					return nil, ErrPolicy
				}
				label = id
			}
		}
		if label == "" {
			continue
		}

		seen[label] = true
		line = policyIdentifier.ReplaceAllString(strings.TrimSpace(line), "")
		line = strings.Join(strings.Fields(line), " ")
		result = append(result, line)
	}
	if len(seen) != len(owned) {
		return nil, ErrPolicy
	}
	return result, nil
}

func expectedPolicyRules(ctx context.Context, program domain.OPNsensePolicyProgram) ([]string, error) {
	if program.Model.RemovalOf != "" && len(program.Rules) == 0 {
		return []string{}, nil
	}
	text := compiler.RenderOPNsensePolicy(program)
	if len(text) == 0 {
		return nil, ErrPolicy
	}
	parsed, err := queryInput(ctx, bytes.NewReader(text), "/sbin/pfctl", "-nvf", "-")
	if err != nil {
		return nil, err
	}
	owned := policyRowIDs(program)
	result, err := canonicalPolicyRules(parsed, owned)
	if err != nil {
		return nil, fmt.Errorf("%w: native candidate normalization", ErrPolicy)
	}
	return result, nil
}

func policyActiveRules(ctx context.Context, program domain.OPNsensePolicyProgram) (string, error) {
	expected, err := expectedPolicyRules(ctx, program)
	if err != nil {
		return "", err
	}
	owned := policyRowIDs(program)
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		return "", err
	}
	actual, err := canonicalPolicyRules(active.root, owned)
	if err != nil || !reflect.DeepEqual(expected, actual) {
		return "", fmt.Errorf("%w: active owned rules differ from the program", ErrPolicy)
	}
	raw, _ := json.Marshal(actual)
	return hashObservation(string(raw)), nil
}

// ObservePolicy verifies current model ownership, ordered active rules and
// direct native first hops/returns. It never changes an external modification.
func ObservePolicy(ctx context.Context, p domain.OPNsensePolicyPreparation) (string, error) {
	if !compiler.ValidOPNsensePolicyPreparation(p) {
		return "", ErrPolicy
	}
	current, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: p.Program})
	if err != nil || current.GroupDigest != p.CandidateGroupDigest || current.ExternalDigest != p.ExternalModelDigest {
		return "", errors.Join(ErrPolicy, err)
	}
	paths, err := observePolicyPaths(ctx, p.Program)
	if err != nil || paths != p.PathDigest {
		return "", errors.Join(ErrPolicy, err)
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return "", err
	}
	if err := observePolicyDNS(ctx, p); err != nil {
		return "", err
	}
	if p.Removal != nil {
		if err := verifyPolicyRemovalRules(ctx, p, false); err != nil {
			return "", err
		}
		return hashObservation(p.CandidateGroupDigest + ":" + p.NativeUnmanagedDigest + ":" + p.Program.Model.RemovalOf), nil
	}
	return policyActiveRules(ctx, p.Program)
}

func WritePolicy(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation, protect bool, authorize func() error) error {
	if !compiler.ValidOPNsensePolicyPreparation(p) || authorize == nil || lock == nil {
		return ErrPolicy
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return err
	}
	if err := authorize(); err != nil {
		return err
	}
	program := p.Program
	expected := p.CandidateGroupDigest
	if protect {
		var err error
		program, err = compiler.OPNsensePolicyProtectionProgram(p)
		if err != nil {
			return err
		}
		expected = p.ProtectionGroupDigest
	} else if p.Removal != nil {
		if err := verifyPolicyRemovalStates(ctx, p); err != nil {
			return err
		}
	}
	if !protect && p.DNS != nil {
		protected, err := compiler.OPNsensePolicyProtectionProgram(p)
		if err != nil {
			return err
		}
		current, err := policyModel(ctx, lock, policyModelRequest{Operation: "read", Program: program})
		if err != nil || current.GroupDigest != p.ProtectionGroupDigest || current.ExternalDigest != p.ExternalModelDigest {
			return errors.Join(ErrPolicy, err)
		}
		if _, err := policyActiveRules(ctx, protected); err != nil {
			return err
		}
		if err := applyPolicyDNS(ctx, p, false, authorize); err != nil {
			return err
		}
	}
	if err := writePolicyRows(ctx, lock, p, program, expected, authorize); err != nil {
		return err
	}
	if p.Removal != nil {
		if err := verifyPolicyRemovalRules(ctx, p, protect); err != nil {
			return err
		}
		return authorize()
	}
	return nil
}

func writePolicyRows(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation, program domain.OPNsensePolicyProgram, expected string, authorize func() error) error {
	if err := authorize(); err != nil {
		return err
	}
	result, err := policyModel(ctx, lock, policyModelRequest{Operation: "write", Program: program, Rows: compiler.OPNsensePolicyRows(program), ExternalDigest: p.ExternalModelDigest, Allowed: []string{p.GroupBeforeDigest, p.ProtectionGroupDigest, p.CandidateGroupDigest}})
	if err != nil || result.GroupDigest != expected {
		return errors.Join(ErrPolicy, err)
	}
	if err := syncNativeConfig(); err != nil {
		return err
	}
	if err := ReloadGatewayPF(ctx, lock); err != nil {
		return err
	}
	if _, err := policyActiveRules(ctx, program); err != nil {
		return err
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return err
	}
	return authorize()
}

func RestorePolicy(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation) error {
	if !compiler.ValidOPNsensePolicyPreparation(p) || lock == nil {
		return ErrPolicy
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return err
	}
	if p.DNS != nil {
		// Recovery is confined to the original prepared rule group and
		// resolver fragment. Never restore a route while its resolver
		// is still running the failed candidate.
		recovery := func() error { return ctx.Err() }
		protected, err := compiler.OPNsensePolicyProtectionProgram(p)
		if err != nil {
			return err
		}
		if err := writePolicyRows(ctx, lock, p, protected, p.ProtectionGroupDigest, recovery); err != nil {
			return err
		}
		if err := KillPolicyStates(ctx, p.Program); err != nil {
			return err
		}
		if err := applyPolicyDNS(ctx, p, true, recovery); err != nil {
			return err
		}
	}
	result, err := policyModel(ctx, lock, policyModelRequest{Operation: "restore", Program: p.Program, ExternalDigest: p.ExternalModelDigest, Allowed: []string{p.GroupBeforeDigest, p.ProtectionGroupDigest, p.CandidateGroupDigest}, RestoreRows: p.OriginalRows})
	if err != nil || result.GroupDigest != p.GroupBeforeDigest {
		return errors.Join(ErrPolicy, err)
	}
	if err := syncNativeConfig(); err != nil {
		return err
	}
	if err := ReloadGatewayPF(ctx, lock); err != nil {
		return err
	}
	if p.Removal != nil {
		if _, err := policyActiveRules(ctx, p.Removal.Predecessor); err != nil {
			return err
		}
		return verifyPolicyUnmanaged(ctx, p)
	}
	return nil
}

func KillPolicyStates(ctx context.Context, program domain.OPNsensePolicyProgram) error {
	protect, err := compiler.OPNsensePolicyBlockingProgram(program)
	if err != nil {
		return err
	}
	for _, r := range protect.Rules {
		for _, destination := range r.Destinations {
			if _, err := query(ctx, "/sbin/pfctl", "-k", r.Source.String(), "-k", destination.String()); err != nil {
				return err
			}
		}
	}
	return nil
}

func policyUnmanagedFingerprint(ctx context.Context, raw string, program, protection domain.OPNsensePolicyProgram, original []string) (string, error) {
	return policyUnmanagedFingerprintWithTables(raw, program, protection, original, func(name string) (string, error) {
		return query(ctx, "/sbin/pfctl", "-t", name, "-T", "show")
	})
}

func policyBaselineFingerprint(ctx context.Context, active activeRuleSet) (string, error) {
	readTable := func(name string) (string, error) {
		return query(ctx, "/sbin/pfctl", "-t", name, "-T", "show")
	}
	root, err := policyRulesFingerprintWithTables(active.root, readTable)
	if err != nil {
		return "", err
	}
	if active.expanded == active.root {
		return hashObservation(root + ":" + root), nil
	}
	expanded, err := policyRulesFingerprintWithTables(active.expanded, readTable)
	if err != nil {
		return "", err
	}
	return hashObservation(root + ":" + expanded), nil
}

func verifyPolicyUnmanaged(ctx context.Context, p domain.OPNsensePolicyPreparation) error {
	protected, err := compiler.OPNsensePolicyProtectionProgram(p)
	if err != nil {
		return err
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		return err
	}
	fingerprint, err := policyUnmanagedFingerprint(ctx, active.root, p.Program, protected, p.OriginalRows)
	if err != nil || fingerprint != p.NativeUnmanagedDigest {
		return fmt.Errorf("%w: unowned active PF rules changed", ErrPolicy)
	}
	return nil
}
