//go:build freebsd

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func runDomainCommand(command string, f map[string]string) (bool, error) {
	switch command {
	case "opn-domain-test":
		return true, runOPNDomainTest(f)
	}
	return false, nil
}

func runOPNDomainTest(f map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	matcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
		Version: domain.DNSGroupVersion{TenantID: labTenant, LibraryID: "takeover", GroupID: "claude", Revision: 1},
		Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "claude.test"}},
	})
	if err != nil {
		return err
	}
	claudeGroup := matcher.Group()
	nodeScope := domain.NodeRecoveryScope{TenantID: labTenant, NodeID: "opnsense", NamespaceID: labNS}
	resolver := domain.DNSResolverScope{
		Node: nodeScope, IngressPointID: "lan", ResolverID: "dnsmasq", Generation: 1,
	}
	aliasName, aliasDigest := compiler.OPNsenseDNSAliasIdentity(resolver, claudeGroup.Version)
	sourcePrefix := netip.MustParsePrefix(defaultFlag(f, "source", "10.30.0.50/32"))
	scope := labScope()
	scope.InternalDestinations = []netip.Prefix{}
	model := domain.OPNsensePolicyModel{
		TenantID:      labTenant,
		NodeID:        "opnsense",
		NamespaceID:   labNS,
		SystemVersion: domain.OPNsenseScopedRuleVersion,
		Lease:         domain.OPNsensePolicyLease{ID: "clients", AnchorUUID: "12345678-1234-5678-9234-123456789abc", Sequence: 10000},
		Scope:         scope,
		Sources:       []domain.OPNsensePolicySource{{SubjectID: "company-client", InterfaceKey: "lan", Device: "vtnet1", Source: sourcePrefix}},
		Egresses: []domain.OPNsensePolicyEgress{
			{ID: "lxc", Gateway: domain.OPNsenseGateway{Name: "LXC110_GW", InterfaceKey: "lan", Device: "vtnet1", NextHop: netip.MustParseAddr("10.30.0.10")}, MinimumMTU: 1500},
			{ID: "wan", Gateway: domain.OPNsenseGateway{Name: "WAN_GW", InterfaceKey: "wan", Device: "vtnet0", NextHop: netip.MustParseAddr("198.18.30.3")}, MinimumMTU: 1500},
		},
		DNSResolver: &domain.OPNsenseDNSResolver{
			Scope: resolver, IngressDevice: "vtnet1", IdleTimeoutSeconds: 3600,
		},
	}
	policy := domain.Policy{
		Default: &domain.Action{Kind: domain.ActionBlock},
		Rules: []domain.Rule{{
			ID:     "claude",
			Order:  1,
			Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
			Action: domain.Action{Kind: domain.ActionRoute, Egress: "lxc", Alternatives: []string{"wan"}},
		}},
	}
	analysis := domain.IntentAnalysis{
		Resolved: domain.ResolvedPolicy{TenantID: labTenant, Policy: policy},
		DNSConditions: []domain.DNSRuleCondition{{
			RuleID: "claude",
			Groups: []domain.DNSGroupVersion{claudeGroup.Version},
		}},
	}
	dnsProgram, err := compiler.CompileOPNsenseDNSPolicyProgram(analysis, model, resolver, "vtnet1")
	if err != nil {
		return fmt.Errorf("compile opnsense dns policy: %w", err)
	}
	dnsProgram.DNS = &domain.OPNsenseDNSPolicy{
		Groups:     []domain.DNSDomainGroup{claudeGroup},
		Conditions: analysis.DNSConditions,
	}
	renderedDNS := compiler.RenderOPNsensePolicy(dnsProgram)
	result := map[string]any{
		"aliasName":             aliasName,
		"aliasDigest":           aliasDigest,
		"dnsRulesCompiled":      len(dnsProgram.Rules),
		"renderedDNSBytes":      len(renderedDNS),
		"renderedContainsAlias": strings.Contains(string(renderedDNS), "<"+aliasName+">"),
		"renderedDNSPreview":    string(renderedDNS),
	}

	if f["install"] == "true" {
		if err := opnsense.InstallNativeActions(ctx); err != nil {
			return fmt.Errorf("install native actions: %w", err)
		}
		// Register using the static PF table program for the same class destinations.
		staticModel := model
		staticModel.DNSResolver = nil
		staticPolicy := domain.Policy{
			Default: &domain.Action{Kind: domain.ActionBlock},
			Rules: []domain.Rule{{
				ID:     "claude-class",
				Order:  1,
				Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}},
				Action: domain.Action{Kind: domain.ActionRoute, Egress: "lxc"},
			}},
		}
		// Use a large enough prefix list (> threshold) or standard rule + table check.
		// First try PreparePolicyDNS directly to record real native resolver readiness.
		if err := opnsense.RegisterPolicyLease(ctx, dnsProgram); err != nil {
			result["registerLeaseError"] = err.Error()
		} else {
			result["registerLeaseOK"] = true
			if prepDNS, err := opnsense.PreparePolicyDNS(ctx, dnsProgram, nil); err != nil {
				result["preparePolicyDNSError"] = err.Error()
			} else {
				result["preparePolicyDNSOK"] = true
				lock, err := opnLock()
				if err != nil {
					return err
				}
				defer lock.Close()
				okFn := func() error { return ctx.Err() }
				if err := opnsense.WritePolicy(ctx, lock, prepDNS, true, okFn); err != nil {
					_ = opnsense.RestorePolicy(ctx, lock, prepDNS)
					result["writeDNSProtectError"] = err.Error()
				} else if err := opnsense.WritePolicy(ctx, lock, prepDNS, false, okFn); err != nil {
					_ = opnsense.RestorePolicy(ctx, lock, prepDNS)
					result["writeDNSActivateError"] = err.Error()
				} else if obs, err := opnsense.ObservePolicy(ctx, prepDNS); err != nil {
					result["observeDNSError"] = err.Error()
				} else {
					result["writeDNSOK"] = true
					result["observeDNS"] = obs
				}
			}
			// Always also test compiling, installing, reading back a native PF table/alias via PreparePolicy+WritePolicy.
			// Build >256 non-contiguous prefixes (including 203.0.113.7/32) so
			// the OPNsense compiler emits an owned sy_pt_* PF table.
			tablePolicy := staticPolicy
			var tablePrefixes []netip.Prefix
			tablePrefixes = append(tablePrefixes, netip.MustParsePrefix("203.0.113.7/32"))
			for i := 0; i < 260; i++ {
				third := i / 128
				fourth := (i%128)*2 + 1
				tablePrefixes = append(tablePrefixes, netip.MustParsePrefix(fmt.Sprintf("198.51.%d.%d/32", third+1, fourth)))
			}
			tablePolicy.Rules[0].Match.Destinations = tablePrefixes
			tableProgram, err := compiler.CompileOPNsensePolicyProgram(labTenant, tablePolicy, staticModel)
			if err != nil {
				result["compileTableError"] = err.Error()
			} else {
				tables := compiler.OPNsensePolicyTables(tableProgram)
				result["compiledTableCount"] = len(tables)
				if len(tables) > 0 {
					result["compiledTableName"] = tables[0].Name
					result["compiledTableMembers"] = len(tables[0].Members)
				}
				prepTable, err := opnsense.PreparePolicy(ctx, tableProgram)
				if err != nil {
					result["prepareTableError"] = err.Error()
				} else {
					lock, err := opnLock()
					if err != nil {
						return err
					}
					defer lock.Close()
					okFn := func() error { return ctx.Err() }
					if err := opnsense.WritePolicy(ctx, lock, prepTable, true, okFn); err != nil {
						_ = opnsense.RestorePolicy(ctx, lock, prepTable)
						result["writeTableProtectError"] = err.Error()
					} else if err := opnsense.WritePolicy(ctx, lock, prepTable, false, okFn); err != nil {
						_ = opnsense.RestorePolicy(ctx, lock, prepTable)
						result["writeTableActivateError"] = err.Error()
					} else {
						obs, err := opnsense.ObservePolicy(ctx, prepTable)
						result["writeTableOK"] = true
						if err != nil {
							result["observeTableError"] = err.Error()
						} else {
							result["observeTableOK"] = true
							result["observeTableDigest"] = obs
						}
						if len(tables) > 0 {
							shown, err := exec.Command("/sbin/pfctl", "-t", tables[0].Name, "-T", "show").Output()
							if err != nil {
								result["pfctlShowError"] = err.Error()
							} else {
								members := strings.Fields(string(shown))
								result["pfctlTableMembersCount"] = len(members)
								containsTarget := false
								for _, m := range members {
									if m == "203.0.113.7" || m == "203.0.113.7/32" {
										containsTarget = true
									}
								}
								result["pfctlContainsClaudeIP"] = containsTarget
							}
						}
						sr, _ := exec.Command("/sbin/pfctl", "-sr").Output()
						ownedRules := 0
						for _, line := range strings.Split(string(sr), "\n") {
							if strings.Contains(line, "sy_pt_") || strings.Contains(line, aliasName) {
								ownedRules++
							}
						}
						result["pfctlOwnedRulesCount"] = ownedRules
					}
				}
			}
		}
	}
	enc := json.NewEncoder(deferSafeStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func deferSafeStdout() *safeLineWriter {
	return &safeLineWriter{}
}

// safeLineWriter prefixes lines starting with "routes" to avoid the serial
// console quirk noted for OPNsense guest-exec.
type safeLineWriter struct{}

func (w *safeLineWriter) Write(p []byte) (int, error) {
	text := string(p)
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "routes") {
			lines[i] = " " + l
		}
	}
	_, err := fmt.Print(strings.Join(lines, "\n"))
	return len(p), err
}
