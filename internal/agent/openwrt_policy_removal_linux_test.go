//go:build linux

package agent

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func TestOpenWrtRemovalJournalRequiresExactVerifiedPredecessor(t *testing.T) {
	oldProgram := domain.OpenWrtPolicyProgram{Routing: domain.LinuxRoutedProgram{
		ManagedSources: []domain.LinuxForwardBlock{{SubjectID: "device", Interface: "eth2", Source: netip.MustParsePrefix("192.0.2.10/32")}}}}
	old := openWrtPolicyRecord{Phase: "verified", Permit: domain.InitialBlockPermit{TenantID: "tenant", NodeID: "router", NamespaceID: "root",
		LeaseID: "roles", ReleaseResourceID: "policy", TargetRevision: 4, Epoch: "epoch"}, Management: strings.Repeat("d", 64),
		Plan: compiler.OpenWrtPolicyCapabilities{Preparation: domain.OpenWrtPolicyPreparation{Candidate: domain.OpenWrtPolicyCandidate{Program: oldProgram}}},
		Result: &OpenWrtRoutedResult{Rules: openwrt.FW4RoutedInstallationObservation{DefinitionsDigest: strings.Repeat("a", 64),
			ForwardDigest: strings.Repeat("b", 64), ClassifierDigest: strings.Repeat("c", 64)}}}
	next := openWrtPolicyRecord{Phase: "activating", Permit: old.Permit, Management: old.Management}
	next.Permit.PreviousRevision = old.Permit.TargetRevision
	next.Permit.TargetRevision++
	next.Plan.Preparation = domain.OpenWrtPolicyPreparation{Expected: domain.OpenWrtForwardBlockPrior{DefinitionsDigest: old.Result.Rules.DefinitionsDigest},
		PriorForwardDigest: old.Result.Rules.ForwardDigest, PriorClassifierDigest: old.Result.Rules.ClassifierDigest,
		Candidate: domain.OpenWrtPolicyCandidate{Program: domain.OpenWrtPolicyProgram{RemovalOf: compiler.OpenWrtPolicyProgramDigest(oldProgram)}}}
	if !next.succeeds(old) {
		t.Fatal("exact active predecessor did not allow removal recovery journal")
	}
	tampered := old
	tampered.Plan.Preparation.Candidate.Program.Routing.ManagedSources = nil
	if next.succeeds(tampered) {
		t.Fatal("journal accepted removal against another program")
	}
	tampered = old
	tampered.Permit.TargetRevision--
	if next.succeeds(tampered) {
		t.Fatal("journal accepted an older revision as exact predecessor")
	}
}
