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
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/durablefile"
	"switchyard/internal/telemetry/pfstage"
)

//go:embed native/policy_filter.php
var policyFilterScript []byte

type policyModelState struct {
	Status         string   `json:"status"`
	Rows           []string `json:"rows,omitempty"`
	GroupDigest    string   `json:"groupSha256,omitempty"`
	ExternalDigest string   `json:"externalSha256,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	// Tables are the owned table aliases and their exact members as the
	// native model holds them.
	Tables []policyTableState `json:"tables,omitempty"`
}

// policyTableState is one owned table alias with its members.
type policyTableState struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

type policyModelRequest struct {
	Operation      string                       `json:"operation"`
	Program        domain.OPNsensePolicyProgram `json:"program"`
	Rows           []map[string]string          `json:"rows"`
	ExternalDigest string                       `json:"externalSha256,omitempty"`
	Allowed        []string                     `json:"allowedGroupSha256,omitempty"`
	RestoreRows    []string                     `json:"restoreRows,omitempty"`
	DNSAliases     []policyDNSAlias             `json:"dnsAliases,omitempty"`
	PolicyTables   []policyTableAlias           `json:"policyTables,omitempty"`
	// RestoreTables, when set, is the exact owned table set a restore puts back.
	RestoreTables *[]policyTableState `json:"restoreTables,omitempty"`
}

// policyTableAlias is one owned PF table declared in the native alias model.
type policyTableAlias struct {
	Name        string   `json:"name"`
	Members     []string `json:"members"`
	Description string   `json:"description"`
}

// plannedPolicyTables lists the aliases a program's rules reference.
func plannedPolicyTables(program domain.OPNsensePolicyProgram) []policyTableAlias {
	tables := compiler.OPNsensePolicyTables(program)
	result := make([]policyTableAlias, 0, len(tables))
	for _, table := range tables {
		result = append(result, policyTableAlias{Name: table.Name, Members: compiler.OPNsensePolicyTableMembers(table),
			Description: "switchyard:policy-table:v1:" + table.Name})
	}
	return result
}

type policyDNSAlias struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Expire      uint32 `json:"expire"`
}

func plannedPolicyDNSAliases(program domain.OPNsensePolicyProgram, dns *domain.OPNsenseDNSChange) ([]policyDNSAlias, error) {
	if dns == nil || len(dns.Provision) == 0 {
		return nil, nil
	}
	transition, err := buildDnsmasqPFTransition(program, dns.Previous)
	if err != nil {
		return nil, err
	}
	aliases := make([]policyDNSAlias, 0, len(dns.Provision))
	for _, name := range dns.Provision {
		i := slices.IndexFunc(transition.introduced.aliases, func(a DnsmasqPFAlias) bool { return a.Name == name })
		if i < 0 {
			return nil, ErrDnsmasqPF
		}
		a := transition.introduced.aliases[i]
		aliases = append(aliases, policyDNSAlias{Name: a.Name, Description: a.Description, Expire: uint32(a.IdleTimeout / time.Second)})
	}
	return aliases, nil
}

func policyModel(ctx context.Context, lock *os.File, r policyModelRequest) (policyModelState, error) {
	var empty, state policyModelState
	if ctx == nil || os.Geteuid() != 0 {
		return empty, ErrPolicy
	}
	if detail := nativeAssetMismatch("/usr/local/opnsense/scripts/Switchyard/policy_filter.php", policyFilterScript); detail != "" {
		return empty, fmt.Errorf("%w: %s", ErrPolicy, detail)
	}
	if detail := nativeAssetMismatch("/usr/local/opnsense/service/conf/actions.d/actions_switchyard.conf", scopedGatewayActions); detail != "" {
		return empty, fmt.Errorf("%w: %s", ErrPolicy, detail)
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
	return preparePolicy(ctx, program, nil, nil, nil, nil, nil, nil)
}

func PreparePolicyDNS(ctx context.Context, program domain.OPNsensePolicyProgram, previous *domain.OPNsenseDNSPolicy) (domain.OPNsensePolicyPreparation, error) {
	change, err := prepareDnsmasqPFTransition(ctx, program, previous)
	if err != nil {
		return domain.OPNsensePolicyPreparation{}, err
	}
	return preparePolicy(ctx, program, nil, change, nil, nil, nil, nil)
}

func PreparePolicyRemoval(ctx context.Context, program domain.OPNsensePolicyProgram, removal domain.OPNsensePolicyRemoval) (domain.OPNsensePolicyPreparation, error) {
	if !compiler.OPNsensePolicyRemovalMatches(program, removal.Predecessor) {
		return domain.OPNsensePolicyPreparation{}, ErrPolicy
	}
	if _, err := policyActiveRules(ctx, removal.Predecessor); err != nil {
		return domain.OPNsensePolicyPreparation{}, err
	}
	return preparePolicy(ctx, program, &removal, nil, nil, nil, nil, nil)
}

func PrepareMeshPolicy(ctx context.Context, expected domain.OPNsensePolicyPreparation) (domain.OPNsensePolicyPreparation, error) {
	defer pfstage.Step(ctx, pfstage.Recheck)()
	if removal := expected.Removal; removal != nil {
		if !compiler.OPNsensePolicyRemovalMatches(expected.Program, removal.Predecessor) {
			return domain.OPNsensePolicyPreparation{}, ErrPolicy
		}
		if _, err := policyActiveRules(ctx, removal.Predecessor); err != nil {
			guard, err := compiler.OPNsensePolicyProtectionProgram(expected)
			if err != nil {
				return domain.OPNsensePolicyPreparation{}, err
			}
			if _, err := policyActiveRules(ctx, guard, removal.Predecessor); err != nil {
				return domain.OPNsensePolicyPreparation{}, err
			}
		}
	}
	var dns *domain.OPNsenseDNSChange
	if expected.DNS != nil {
		var err error
		dns, err = prepareDnsmasqPFTransition(ctx, expected.Program, expected.DNS.Previous)
		if err != nil {
			return domain.OPNsensePolicyPreparation{}, err
		}
	}
	return preparePolicy(ctx, expected.Program, expected.Removal, dns, expected.WithdrawFrom, expected.MeshLocal, expected.StagedLocal, expected.ContinuationProtection)
}

func preparePolicy(ctx context.Context, program domain.OPNsensePolicyProgram, removal *domain.OPNsensePolicyRemoval, dns *domain.OPNsenseDNSChange,
	withdrawFrom *domain.OPNsensePolicyProgram, meshLocal *domain.OPNsenseMeshLocalBaseline, stagedLocal *domain.OPNsenseStagedLocalBaseline, continuation *domain.PFContinuationProtection,
) (domain.OPNsensePolicyPreparation, error) {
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
	request := policyModelRequest{Operation: "prepare", Program: program, Rows: compiler.OPNsensePolicyRows(program), ExternalDigest: before.ExternalDigest, Allowed: []string{before.GroupDigest},
		PolicyTables: plannedPolicyTables(program)}
	if dns != nil {
		request.DNSAliases, err = plannedPolicyDNSAliases(program, dns)
		if err != nil {
			return empty, err
		}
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
	draft := domain.OPNsensePolicyPreparation{Program: program, Removal: removal, WithdrawFrom: withdrawFrom, MeshLocal: meshLocal, StagedLocal: stagedLocal, ContinuationProtection: continuation}
	protection, err := compiler.OPNsensePolicyProtectionProgram(draft)
	if err != nil {
		return empty, err
	}
	request.Program = protection
	request.Rows = compiler.OPNsensePolicyRows(protection)
	if continuation == nil {
		request.DNSAliases = nil
	}
	protected, err := policyModel(ctx, nil, request)
	if err != nil {
		return empty, err
	}
	transition := protection
	var transitionDigest string
	if withdrawFrom != nil || continuation != nil {
		transition, err = compiler.OPNsensePolicyTransitionProtection(draft)
		if err != nil {
			return empty, err
		}
		if _, err := expectedPolicyRules(ctx, transition); err != nil {
			return empty, err
		}
		request.Program, request.Rows = transition, compiler.OPNsensePolicyRows(transition)
		held, err := policyModel(ctx, nil, request)
		if err != nil {
			return empty, err
		}
		transitionDigest = held.GroupDigest
	}
	after, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: program})
	if err != nil || !reflect.DeepEqual(before, after) {
		return empty, errors.Join(ErrPolicy, err)
	}
	latest, err := observeActiveRuleSet(ctx)
	if err != nil || !latest.sameRules(active) {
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
		if err != nil || observed.Native != dns.Native || !slices.Equal(observed.Provision, dns.Provision) {
			return empty, errors.Join(ErrDnsmasqPF, err)
		}
	}
	unmanaged, err := policyUnmanagedFingerprint(ctx, active.root, program, transition, before.Rows)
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
		NativeCandidateDigest: hashObservation(string(rendered)), PathDigest: paths,
		WithdrawFrom: withdrawFrom, TransitionGroupDigest: transitionDigest, MeshLocal: meshLocal, StagedLocal: stagedLocal, ContinuationProtection: continuation}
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
	if os.Geteuid() != 0 || !domain.SupportedOPNsenseSystemVersion(program.Model.SystemVersion) {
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
		if err != nil || actual.Device != s.Device || actual.Prefix.Bits() > s.Source.Bits() || !actual.Prefix.Contains(s.Source.Addr()) {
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
	parsed, err := queryInput(ctx, bytes.NewReader(text), "/sbin/pfctl", "-P", "-nvf", "-")
	if err != nil {
		return nil, err
	}
	owned := policyActiveRowIDs(program)
	result, err := canonicalPolicyRules(parsed, owned)
	if err != nil {
		return nil, fmt.Errorf("%w: native candidate normalization", ErrPolicy)
	}
	return result, nil
}

func policyActiveRules(ctx context.Context, program domain.OPNsensePolicyProgram, alternatives ...domain.OPNsensePolicyProgram) (string, error) {
	return policyActiveRulesFrom(ctx, func() (activeRuleSet, error) { return observeActiveRuleSet(ctx) }, program, alternatives...)
}

func policyActiveRulesFrom(ctx context.Context, read func() (activeRuleSet, error), program domain.OPNsensePolicyProgram, alternatives ...domain.OPNsensePolicyProgram) (string, error) {
	expected, err := expectedPolicyRules(ctx, program)
	if err != nil {
		return "", err
	}
	owned := policyActiveRowIDs(program)
	active, err := read()
	if err != nil {
		return "", err
	}
	for id := range policyRowIDs(alternatives...) {
		if !owned[id] && strings.Contains(active.expanded, `label "`+id+`"`) {
			return "", errors.Join(fmt.Errorf("%w: retired owned PF rule remains active", ErrPolicy), active.mismatch())
		}
	}
	actual, err := canonicalPolicyRules(active.root, owned)
	if err != nil || !reflect.DeepEqual(expected, actual) {
		return "", errors.Join(fmt.Errorf("%w: active owned rules differ from the program", ErrPolicy), active.mismatch())
	}
	raw, _ := json.Marshal(actual)
	return hashObservation(string(raw)), nil
}

// ObservePolicy verifies current model ownership, ordered active rules and
// direct native first hops/returns. It never changes an external modification.
func ObservePolicy(ctx context.Context, p domain.OPNsensePolicyPreparation) (string, error) {
	return observePolicy(ctx, p, nil)
}

func observePolicy(ctx context.Context, p domain.OPNsensePolicyPreparation, adjacent *policyModelState) (string, error) {
	defer pfstage.Step(ctx, pfstage.Readback)()
	if !compiler.ValidOPNsensePolicyPreparation(p) {
		return "", ErrPolicy
	}
	current, err := adjacentPolicyModel(ctx, p.Program, adjacent)
	if err != nil {
		return "", errors.Join(ErrPolicy, err)
	}
	if current.GroupDigest != p.CandidateGroupDigest || current.ExternalDigest != p.ExternalModelDigest {
		return "", errors.Join(ErrPolicy, ErrScopedConfig)
	}
	paths, err := observePolicyPaths(ctx, p.Program)
	if err != nil || paths != p.PathDigest {
		return "", errors.Join(ErrPolicy, err)
	}
	if p.DNS == nil && p.Removal == nil {
		return observeOwnedAndUnmanagedPF(ctx, p, p.Program, true)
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
	return observedPolicyRules(ctx, p, p.Program)
}

// adjacentPolicyModel is only given the result of the immediately preceding
// model read for this program, with no mutation in between.
func adjacentPolicyModel(ctx context.Context, program domain.OPNsensePolicyProgram, adjacent *policyModelState) (policyModelState, error) {
	if adjacent != nil && policyReadbackLocked(ctx) {
		return *adjacent, nil
	}
	return policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: program})
}

func observedPolicyRules(ctx context.Context, p domain.OPNsensePolicyPreparation, active domain.OPNsensePolicyProgram) (string, error) {
	return observedPolicyRulesFrom(ctx, p, active, func() (activeRuleSet, error) { return observeActiveRuleSet(ctx) })
}

func observedPolicyRulesFrom(ctx context.Context, p domain.OPNsensePolicyPreparation, active domain.OPNsensePolicyProgram,
	read func() (activeRuleSet, error),
) (string, error) {
	defer pfstage.Step(ctx, pfstage.Readback)()
	if p.WithdrawFrom == nil {
		return policyActiveRulesFrom(ctx, read, active)
	}
	transition, err := compiler.OPNsensePolicyTransitionProtection(p)
	if err != nil {
		return "", err
	}
	return policyActiveRulesFrom(ctx, read, active, *p.WithdrawFrom, p.Program, transition)
}

func observeOwnedAndUnmanagedPF(ctx context.Context, p domain.OPNsensePolicyPreparation, active domain.OPNsensePolicyProgram, unmanagedFirst bool) (string, error) {
	read := activePFCheckReader(ctx, func() (activeRuleSet, error) { return observeActiveRuleSet(ctx) })
	if unmanagedFirst {
		if err := verifyPolicyUnmanagedFrom(ctx, p, read); err != nil {
			return "", err
		}
		return observedPolicyRulesFrom(ctx, p, active, read)
	}
	digest, err := observedPolicyRulesFrom(ctx, p, active, read)
	if err != nil {
		return "", err
	}
	return digest, verifyPolicyUnmanagedFrom(ctx, p, read)
}

// ObserveReplayPolicy attests a replayed published version without rewriting
// it. The published program is the version; the enabled candidate is the
// operator's authorized local choice. A replay therefore merges the appliance's
// current enablement into the version and verifies that merged program is PF
// active, instead of writing the published initial position back. A selection
// the version could not have produced is native drift and is refused, never
// adopted and never reset.
func ObserveReplayPolicy(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation,
	authorized map[string]domain.SelectorPosition,
) (string, error) {
	defer pfstage.Step(ctx, pfstage.Readback)()
	if !compiler.ValidOPNsensePolicyPreparation(p) || ctx == nil || lock == nil {
		return "", ErrPolicy
	}
	current, err := policyModel(ctx, lock, policyModelRequest{Operation: "read", Program: p.Program})
	if err != nil {
		return "", errors.Join(ErrPolicy, err)
	}
	if current.ExternalDigest != p.ExternalModelDigest {
		return "", errors.Join(ErrPolicy, ErrScopedConfig)
	}
	merged, observed, ok := compiler.MergeOPNsenseAuthorizedSelection(p.Program, current.Rows, authorized)
	if !ok {
		// The appliance enables a candidate this node never recorded as an
		// authorized switch, for example a manual change in the vendor UI.
		// That is drift: it must be reported, not adopted and not rewritten.
		return "", ErrPolicySelector
	}
	if !reflect.DeepEqual(merged, observed) {
		return "", ErrPolicySelector
	}
	if _, err := expectedPolicyRules(ctx, merged); err != nil {
		return "", err
	}
	return observeOwnedAndUnmanagedPF(ctx, p, merged, true)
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
	if TableOnlyUpdate(p) {
		// Same rows, same stable tables: only members change. The rules stay
		// loaded and PF swaps each table in one operation, so there is no
		// protection window and no filter reload.
		if protect {
			if _, err := observedPolicyRules(ctx, p, program); err == nil {
				return nil
			}
		} else if done, err := writePolicyTables(ctx, lock, p, authorize); err != nil || done {
			return err
		}
	}
	if err := recordPolicyTables(ctx, lock, p); err != nil {
		return err
	}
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
		current, err := policyModel(ctx, lock, policyModelRequest{Operation: "read", Program: program})
		if err != nil || current.ExternalDigest != p.ExternalModelDigest {
			return errors.Join(ErrPolicy, err)
		}
		var protected domain.OPNsensePolicyProgram
		switch current.GroupDigest {
		case p.ProtectionGroupDigest:
			protected, err = compiler.OPNsensePolicyProtectionProgram(p)
		case p.IngressProtectionDigest():
			protected, err = compiler.OPNsensePolicyTransitionProtection(p)
		default:
			return ErrPolicy
		}
		if err != nil {
			return err
		}
		if _, err := observedPolicyRules(ctx, p, protected); err != nil {
			return err
		}
		if err := applyPolicyDNS(ctx, p, false, authorize); err != nil {
			return err
		}
	}
	var aliases []policyDNSAlias
	if protect {
		var err error
		aliases, err = plannedPolicyDNSAliases(p.Program, p.DNS)
		if err != nil {
			return err
		}
	}
	if err := writePolicyRows(ctx, lock, p, program, expected, aliases, authorize); err != nil {
		return err
	}
	if !protect {
		// Only the verified final program retires the previous version's tables.
		if err := prunePolicyTables(ctx, plannedPolicyTables(program)); err != nil {
			return err
		}
	}
	if err := syncPolicyDNSCron(ctx, lock, aliases); err != nil {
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

func syncPolicyDNSCron(ctx context.Context, lock *os.File, aliases []policyDNSAlias) error {
	if len(aliases) == 0 {
		return nil
	}
	_, err := runManagedConfigd(ctx, 15*time.Second, lock, "cron", "restart")
	return err
}

func writePolicyRows(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation, program domain.OPNsensePolicyProgram, expected string, aliases []policyDNSAlias, authorize func() error) error {
	if err := authorize(); err != nil {
		return err
	}
	step := pfstage.Step(ctx, pfstage.ModelWrite)
	result, err := policyModel(ctx, lock, policyModelRequest{Operation: "write", Program: program, Rows: compiler.OPNsensePolicyRows(program), ExternalDigest: p.ExternalModelDigest,
		PolicyTables: plannedPolicyTables(program),
		Allowed:      allowedPolicyGroups(p), DNSAliases: aliases})
	step()
	if err != nil || result.GroupDigest != expected {
		return errors.Join(ErrPolicy, err)
	}
	step = pfstage.Step(ctx, pfstage.ConfigSync)
	err = syncNativeConfig()
	step()
	if err != nil {
		return err
	}
	if err := loadPolicyTables(ctx, plannedPolicyTables(program)); err != nil {
		return err
	}
	step = pfstage.Step(ctx, pfstage.FilterReload)
	err = ReloadGatewayPF(ctx, lock)
	step()
	if err != nil {
		return err
	}
	if _, err := observeOwnedAndUnmanagedPF(WithLockedPolicyReadback(ctx, lock), p, program, false); err != nil {
		return err
	}
	return authorize()
}

func allowedPolicyGroups(p domain.OPNsensePolicyPreparation) []string {
	groups := []string{p.GroupBeforeDigest, p.ProtectionGroupDigest, p.CandidateGroupDigest}
	if p.WithdrawFrom != nil || p.ContinuationProtection != nil {
		groups = append(groups, p.TransitionGroupDigest)
	}
	return groups
}

func RestorePolicy(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation) error {
	if !compiler.ValidOPNsensePolicyPreparation(p) || lock == nil {
		return ErrPolicy
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return err
	}
	aliases, err := plannedPolicyDNSAliases(p.Program, p.DNS)
	if err != nil {
		return err
	}
	if p.DNS != nil {
		// Recovery is confined to the original prepared rule group and
		// resolver fragment. Never restore a route while its resolver
		// is still running the failed candidate.
		recovery := func() error { return ctx.Err() }
		protected, err := compiler.OPNsensePolicyTransitionProtection(p)
		if err != nil {
			return err
		}
		if err := writePolicyRows(ctx, lock, p, protected, p.IngressProtectionDigest(), nil, recovery); err != nil {
			return err
		}
		if err := syncPolicyDNSCron(ctx, lock, aliases); err != nil {
			return err
		}
		if err := killTransitionPolicyStates(ctx, p, protected); err != nil {
			return err
		}
		if err := applyPolicyDNS(ctx, p, true, recovery); err != nil {
			return err
		}
	}
	recorded, err := recordedPolicyTables(p)
	if err != nil {
		return err
	}
	restored := make([]policyTableAlias, 0, len(recorded))
	for _, table := range recorded {
		restored = append(restored, policyTableAlias{Name: table.Name, Members: table.Members})
	}
	result, err := policyModel(ctx, lock, policyModelRequest{Operation: "restore", Program: p.Program, ExternalDigest: p.ExternalModelDigest,
		Allowed: allowedPolicyGroups(p), RestoreRows: p.OriginalRows, DNSAliases: aliases,
		PolicyTables: plannedPolicyTables(p.Program), RestoreTables: &recorded})
	if err != nil || result.GroupDigest != p.GroupBeforeDigest {
		return errors.Join(ErrPolicy, err)
	}
	if err := syncNativeConfig(); err != nil {
		return err
	}
	if _, active := observedPolicyRules(ctx, p, p.Program); TableOnlyUpdate(p) && active == nil {
		// The loaded rules are the original rules: put the members back.
		if err := swapPolicyTables(ctx, lock, p, restored); err != nil {
			return err
		}
	} else {
		if err := loadPolicyTables(ctx, restored); err != nil {
			return err
		}
		if err := ReloadGatewayPF(ctx, lock); err != nil {
			return err
		}
	}
	if err := prunePolicyTables(ctx, restored); err != nil {
		return err
	}
	if err := syncPolicyDNSCron(ctx, lock, aliases); err != nil {
		return err
	}
	if p.Removal != nil {
		restored := p.Removal.Predecessor
		if p.GroupBeforeDigest == p.ProtectionGroupDigest {
			restored, err = compiler.OPNsensePolicyProtectionProgram(p)
			if err != nil {
				return err
			}
		}
		if _, err := policyActiveRules(ctx, restored); err != nil {
			return err
		}
		return verifyPolicyUnmanaged(ctx, p)
	}
	if p.WithdrawFrom != nil {
		restored := *p.WithdrawFrom
		if p.GroupBeforeDigest == p.TransitionGroupDigest {
			restored, err = compiler.OPNsensePolicyTransitionProtection(p)
			if err != nil {
				return err
			}
		}
		if _, err := observedPolicyRules(ctx, p, restored); err != nil {
			return err
		}
		return verifyPolicyUnmanaged(ctx, p)
	}
	return nil
}

func KillPolicyStates(ctx context.Context, program domain.OPNsensePolicyProgram) error {
	defer pfstage.Step(ctx, pfstage.KillStates)()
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

func killTransitionPolicyStates(ctx context.Context, p domain.OPNsensePolicyPreparation, program domain.OPNsensePolicyProgram) error {
	if p.ContinuationProtection == nil {
		return KillMeshPolicyStates(ctx, p, program)
	}
	_, affected, err := compiler.PFContinuationProtectionPrograms(p)
	if err != nil || len(affected.Model.Sources) == 0 {
		return err
	}
	return KillPolicyStates(ctx, affected)
}

func KillMeshPolicyStates(ctx context.Context, p domain.OPNsensePolicyPreparation, program domain.OPNsensePolicyProgram) error {
	affected := compiler.OPNsensePolicyMeshAffectedProgram(p, program)
	if len(affected.Model.Sources) == 0 {
		return nil
	}
	return KillPolicyStates(ctx, affected)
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
	return verifyPolicyUnmanagedFrom(ctx, p, func() (activeRuleSet, error) { return observeActiveRuleSet(ctx) })
}

func verifyPolicyUnmanagedFrom(ctx context.Context, p domain.OPNsensePolicyPreparation, read func() (activeRuleSet, error)) error {
	defer pfstage.Step(ctx, pfstage.Recheck)()
	protected, err := compiler.OPNsensePolicyTransitionProtection(p)
	if err != nil {
		return err
	}
	active, err := read()
	if err != nil {
		return err
	}
	fingerprint, err := policyUnmanagedFingerprint(ctx, active.root, p.Program, protected, p.OriginalRows)
	if err != nil || fingerprint != p.NativeUnmanagedDigest {
		return errors.Join(fmt.Errorf("%w: unowned active PF rules changed", ErrPolicy), active.mismatch(), err)
	}
	return nil
}

// loadPolicyTables fills the owned PF tables before a filter reload activates
// the rules that refer to them. The reload runs without the native alias
// refresh, which only fills tables its generated table file already lists, so a
// table first declared by this reload would be empty and a rule pointing at it
// would match nothing. Each table is replaced in one operation.
func loadPolicyTables(ctx context.Context, tables []policyTableAlias) error {
	for _, table := range tables {
		if _, err := replacePolicyTable(ctx, table.Name, table.Members); err != nil {
			return err
		}
	}
	return nil
}

// replacePolicyTable swaps the members of one PF table in a single atomic
// pfctl operation, verifies the result and returns the prefixes that were added
// or removed.
func replacePolicyTable(ctx context.Context, name string, members []string) ([]netip.Prefix, error) {
	before, err := query(ctx, "/sbin/pfctl", "-t", name, "-T", "show")
	if err != nil {
		before = "" // a table that does not exist yet has no members
	}
	input := strings.Join(members, "\n") + "\n"
	if len(members) == 0 {
		input = ""
	}
	if _, err := queryInput(ctx, strings.NewReader(input), "/sbin/pfctl", "-t", name, "-T", "replace", "-f", "-"); err != nil {
		return nil, fmt.Errorf("%w: replace policy table %s: %v", ErrPolicy, name, err)
	}
	after, err := query(ctx, "/sbin/pfctl", "-t", name, "-T", "show")
	if err != nil {
		return nil, fmt.Errorf("%w: read policy table %s: %v", ErrPolicy, name, err)
	}
	wanted, current, previous := tablePrefixSet(strings.Join(members, "\n")), tablePrefixSet(after), tablePrefixSet(before)
	if len(wanted) != len(current) {
		return nil, fmt.Errorf("%w: policy table %s holds %d members, expected %d", ErrPolicy, name, len(current), len(wanted))
	}
	for prefix := range wanted {
		if !current[prefix] {
			return nil, fmt.Errorf("%w: policy table %s lacks %s", ErrPolicy, name, prefix)
		}
	}
	changed := changedTablePrefixes(previous, wanted)
	return changed, nil
}

// maxTargetedStateKills bounds the per-prefix state removal after a members-only
// swap; a larger change removes the source's internet states instead.
const maxTargetedStateKills = 1024

// writePolicyTables applies a members-only update: the native model stores the
// new members, PF swaps each owned table in one atomic operation and only the
// states of prefixes that entered or left a table are removed, so established
// connections to unchanged destinations are untouched. It reports false when the
// loaded rules do not match the candidate, in which case the caller runs the
// full install.
func writePolicyTables(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation, authorize func() error) (bool, error) {
	if _, err := observedPolicyRules(ctx, p, p.Program); err != nil {
		return false, nil
	}
	if err := authorize(); err != nil {
		return false, err
	}
	if err := recordPolicyTables(ctx, lock, p); err != nil {
		return false, err
	}
	tables := plannedPolicyTables(p.Program)
	step := pfstage.Step(ctx, pfstage.ModelWrite)
	result, err := policyModel(ctx, lock, policyModelRequest{Operation: "write", Program: p.Program, Rows: compiler.OPNsensePolicyRows(p.Program), ExternalDigest: p.ExternalModelDigest,
		PolicyTables: tables, Allowed: allowedPolicyGroups(p)})
	step()
	if err != nil || result.GroupDigest != p.CandidateGroupDigest {
		return false, errors.Join(ErrPolicy, err)
	}
	step = pfstage.Step(ctx, pfstage.ConfigSync)
	err = syncNativeConfig()
	step()
	if err != nil {
		return false, err
	}
	return true, swapPolicyTables(ctx, lock, p, tables)
}

// swapPolicyTables replaces the members of the given tables in PF and removes
// the states of the prefixes that changed.
func swapPolicyTables(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation, tables []policyTableAlias) error {
	step := pfstage.Step(ctx, pfstage.FilterReload)
	var changed []netip.Prefix
	for _, table := range tables {
		moved, err := replacePolicyTable(ctx, table.Name, table.Members)
		if err != nil {
			step()
			return err
		}
		changed = append(changed, moved...)
	}
	step()
	if len(changed) > maxTargetedStateKills {
		if err := KillPolicyStates(ctx, p.Program); err != nil {
			return err
		}
	} else {
		defer pfstage.Step(ctx, pfstage.KillStates)()
		for _, source := range p.Program.Model.Sources {
			for _, destination := range changed {
				if destination.Addr().Is4() != source.Source.Addr().Is4() {
					continue
				}
				if _, err := query(ctx, "/sbin/pfctl", "-k", source.Source.String(), "-k", destination.String()); err != nil {
					return err
				}
			}
		}
	}
	if _, err := observeOwnedAndUnmanagedPF(WithLockedPolicyReadback(ctx, lock), p, p.Program, false); err != nil {
		return err
	}
	return nil
}

// policyTableSnapshotPath keeps the owned tables as they were before the
// current install changed anything, so a rollback can put the exact members
// back. The native model replaces the members in place, so nothing else holds
// them.
const policyTableSnapshotPath = GatewayJournalDirectory + "/policy-tables-restore.json"

type policyTableSnapshot struct {
	Group  string             `json:"groupSha256"`
	Tables []policyTableState `json:"tables"`
}

// recordPolicyTables stores the owned tables of the group the install starts
// from. It writes only while the native model still holds that group, so the
// protection step of the same install never replaces the original.
func recordPolicyTables(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation) error {
	current, err := policyModel(ctx, lock, policyModelRequest{Operation: "read", Program: p.Program})
	if err != nil {
		return err
	}
	if current.GroupDigest != p.GroupBeforeDigest {
		return nil
	}
	tables := current.Tables
	if tables == nil {
		tables = []policyTableState{}
	}
	raw, err := json.Marshal(policyTableSnapshot{Group: p.GroupBeforeDigest, Tables: tables})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(GatewayJournalDirectory, 0700); err != nil {
		return err
	}
	temporary := policyTableSnapshotPath + ".tmp"
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(raw)
	if err == nil {
		err = durablefile.Sync(int(file.Fd()))
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temporary, policyTableSnapshotPath)
}

// recordedPolicyTables returns the tables to put back for the group a restore
// returns to. Rows without table references need none; rows with references and
// no matching record cannot be restored safely.
func recordedPolicyTables(p domain.OPNsensePolicyPreparation) ([]policyTableState, error) {
	raw, err := os.ReadFile(policyTableSnapshotPath)
	if err == nil {
		var snapshot policyTableSnapshot
		if json.Unmarshal(raw, &snapshot) == nil && snapshot.Group == p.GroupBeforeDigest {
			if snapshot.Tables == nil {
				snapshot.Tables = []policyTableState{}
			}
			return snapshot.Tables, nil
		}
	}
	for _, row := range p.OriginalRows {
		if strings.Contains(row, compiler.OPNsensePolicyTablePrefix) {
			return nil, fmt.Errorf("%w: the owned tables of the original group were not recorded", ErrPolicy)
		}
	}
	return []policyTableState{}, nil
}

// prunePolicyTables kills the owned PF tables the loaded rules no longer
// refer to and the program does not list. It runs only after the program's
// rules are active and verified, so the previous version stays complete while
// the replacement is installed and rolled back.
func prunePolicyTables(ctx context.Context, tables []policyTableAlias) error {
	listing, err := query(ctx, "/sbin/pfctl", "-sT")
	if err != nil {
		return err
	}
	rules, err := query(ctx, "/sbin/pfctl", "-sr")
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, table := range tables {
		keep[table.Name] = true
	}
	for _, name := range obsoletePolicyTables(listing, rules, keep) {
		if _, err := query(ctx, "/sbin/pfctl", "-t", name, "-T", "kill"); err != nil {
			return fmt.Errorf("%w: remove retired policy table %s: %v", ErrPolicy, name, err)
		}
	}
	return nil
}
