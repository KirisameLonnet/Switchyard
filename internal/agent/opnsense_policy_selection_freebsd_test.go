//go:build freebsd

package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestOPNsenseSwitchPersistsVerifiedSelectionForReplay(t *testing.T) {
	prefix := netip.MustParsePrefix
	address := netip.MustParseAddr
	lease := domain.OPNsensePolicyLease{ID: "clients", AnchorUUID: "12345678-1234-5678-9234-123456789abc", Sequence: 10000}
	model := domain.OPNsensePolicyModel{TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		SystemVersion: domain.OPNsenseScopedRuleVersion, Lease: lease,
		Scope: domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
			InternetDestinations:   []netip.Prefix{prefix("0.0.0.0/0")},
			InternalDestinations:   []netip.Prefix{prefix("10.0.0.0/8"), prefix("172.16.0.0/12"), prefix("192.168.0.0/16")},
			ManagementDestinations: []netip.Prefix{prefix("198.51.100.0/24")}},
		Sources: []domain.OPNsensePolicySource{{SubjectID: "client", InterfaceKey: "lan", Device: "vtnet2", Source: prefix("10.64.20.11/32")}},
		Egresses: []domain.OPNsensePolicyEgress{
			{ID: "direct", Gateway: domain.OPNsenseGateway{Name: "WAN", InterfaceKey: "wan", Device: "vtnet1", NextHop: address("198.51.100.1")}, MinimumMTU: 1500},
			{ID: "proxy", Gateway: domain.OPNsenseGateway{Name: "PROXY", InterfaceKey: "opt4", Device: "wg2", NextHop: address("10.67.1.2")}, MinimumMTU: 1280},
		},
	}
	block := domain.Action{Kind: domain.ActionBlock}
	policy := domain.Policy{Default: &block, Rules: []domain.Rule{{
		ID: "client", Order: 1,
		Match:  domain.Match{Sources: []netip.Prefix{prefix("10.64.20.11/32")}, Destinations: []netip.Prefix{prefix("203.0.113.10/32")}},
		Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct", Alternatives: []string{"proxy"}},
	}}}
	program, err := compiler.CompileOPNsensePolicyProgram(model.TenantID, policy, model)
	if err != nil {
		t.Fatal(err)
	}
	groups := compiler.OPNsensePolicySelectorGroups(program)
	if len(groups) != 1 || groups[0].Initial != 0 {
		t.Fatalf("unexpected fixture selector: %+v", groups)
	}
	group := groups[0].ID
	digest := strings.Repeat("a", 64)
	now := time.Now().UTC().Truncate(time.Second)
	p := domain.OPNsensePolicyPreparation{SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: program,
		OriginalRows:         []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"></rule>`},
		CandidateGroupDigest: digest, ProtectionGroupDigest: digest, GroupBeforeDigest: digest, ExternalModelDigest: digest,
		NativeUnmanagedDigest: digest, NativeBeforeDigest: digest, PathDigest: digest,
		NativeCandidateDigest: fmt.Sprintf("%x", sha256.Sum256(compiler.RenderOPNsensePolicy(program)))}
	record := opnsensePolicyRecord{SchemaVersion: "switchyard.opnsense-policy-journal.v2", Phase: "verified",
		Preparation: p, PreparedAt: now, Deadline: now.Add(time.Minute), Management: digest,
		Permit: domain.OPNsensePlanPermit{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: model.TenantID, NodeID: model.NodeID, NamespaceID: model.NamespaceID},
			PlanHash: digest, TargetRevision: 1, NodeFence: 1, OperationID: "publish", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339),
			Leases: []domain.OPNsenseRuleLease{{UUID: lease.AnchorUUID, Lease: lease.ID}}},
		Result: &OPNsenseInstallResult{PlanHash: digest, TargetRevision: 1, NodeFence: 1, OperationID: "publish",
			Management: digest, RulesDigest: digest}}
	j, err := openNodeJournal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	if err := record.save(j); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("injected PF verification failure")
	var fail bool
	var attempted []domain.SelectorPosition
	native := func(_ context.Context, lock *os.File, p domain.OPNsensePolicyPreparation,
		authorized map[string]domain.SelectorPosition, id string, position domain.SelectorPosition,
	) (domain.OPNsensePolicyProgram, error) {
		if lock != j.lock || id != group {
			t.Fatalf("native switch used the wrong lock or group")
		}
		attempted = append(attempted, position)
		if fail {
			return domain.OPNsensePolicyProgram{}, refused
		}
		return compiler.SelectOPNsensePolicyPosition(p.Program, id, position)
	}
	if err := switchOPNsenseSelection(t.Context(), j, digest, group, 1, native); err != nil {
		t.Fatal(err)
	}
	saved, err := readOPNsensePolicy(j)
	if err != nil || saved.Selection[group] != 1 {
		t.Fatalf("the same-version replay cannot authorize the switched position: %+v %v", saved.Selection, err)
	}
	fail = true
	if err := switchOPNsenseSelection(t.Context(), j, digest, group, 0, native); !errors.Is(err, refused) {
		t.Fatalf("unverified native switch did not fail: %v", err)
	}
	if saved, err = readOPNsensePolicy(j); err != nil || saved.Selection[group] != 1 || len(attempted) != 2 {
		t.Fatalf("failed switch changed the authorized position: %+v %v", saved.Selection, err)
	}
}
