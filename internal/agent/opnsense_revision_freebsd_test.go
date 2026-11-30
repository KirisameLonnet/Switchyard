//go:build freebsd

package agent

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func revisionTestDigest(fill string) string { return strings.Repeat(fill, 64) }

func revisionTestGateway(name, device, key, hop string) domain.OPNsenseGateway {
	return domain.OPNsenseGateway{Name: name, InterfaceKey: key, Device: device, NextHop: netip.MustParseAddr(hop)}
}

func revisionTestEvidence(current, target domain.OPNsenseGateway) domain.OPNsenseRuleEvidence {
	return domain.OPNsenseRuleEvidence{
		SchemaVersion: domain.OPNsenseRuleEvidenceSchema, SystemVersion: domain.OPNsenseScopedRuleVersion,
		Rule: domain.OPNsenseFilterRule{UUID: "f38ae921-7888-4f2b-ad7f-2e88dfefb6eb", Lease: "packet-lease",
			Family: "inet", Protocol: "tcp", InterfaceKey: "opt1", Device: "epair0a", Sequence: 10,
			Source: netip.MustParseAddr("192.0.2.42"), Destination: netip.MustParseAddr("203.0.113.70"), DestinationPort: 45026,
			CurrentGateway: current, TargetGateway: target, ModelDigest: revisionTestDigest("a")},
		PFRulePosition: 1, PFRuleDigest: revisionTestDigest("b"), PFRulesDigest: revisionTestDigest("c"),
	}
}

func revisionTestPermit(revision, expected, fence uint64, operation, plan string) domain.OPNsensePlanPermit {
	return domain.OPNsensePlanPermit{
		NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "scope"},
		OperationID:       operation, AuthorityEpoch: "epoch", AuthorityGeneration: 1, NodeFence: fence,
		ReleaseResourceID: "policy", ReleaseWorkID: "work", TargetRevision: revision, ExpectedCurrentRevision: expected,
		InputGeneration: 1, PlanHash: plan, ArtifactDigest: revisionTestDigest("d"),
		ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		Leases:    []domain.OPNsenseRuleLease{{UUID: "f38ae921-7888-4f2b-ad7f-2e88dfefb6eb", Lease: "packet-lease"}},
	}
}

func revisionTestVerified(p domain.OPNsensePlanPermit, rules []domain.OPNsenseRuleEvidence) opnsenseJournalRecord {
	result := OPNsenseInstallResult{PlanHash: p.PlanHash, TargetRevision: p.TargetRevision, OperationID: p.OperationID,
		NodeFence: p.NodeFence, RulesDigest: rules[0].PFRulesDigest, Management: revisionTestDigest("e")}
	assignment := OPNsenseAssignment{Permit: p, Rules: rules,
		Ingress: []opnsense.IngressIdentity{{Device: "epair0a", Source: netip.MustParseAddr("192.0.2.42")}}}
	return opnsenseJournalRecord{Schema: opnsenseJournalSchema, Phase: "verified", Permit: p,
		Candidate: revisionTestDigest("f"), Path: result.Management, Result: &result,
		Recovery: newOPNsenseRecovery(assignment, time.Now().UTC(), time.Now().Add(time.Minute))}
}

func TestAdvancingOPNsenseRevision(t *testing.T) {
	a := revisionTestGateway("SWY_PACKET_A", "epair0a", "opt1", "198.51.100.14")
	b := revisionTestGateway("SWY_PACKET_B", "epair1a", "opt1", "198.51.101.15")
	c := revisionTestGateway("SWY_PACKET_C", "epair2a", "opt2", "198.51.102.16")
	verified := revisionTestVerified(revisionTestPermit(1, 0, 1, "pf-initial", revisionTestDigest("1")),
		[]domain.OPNsenseRuleEvidence{revisionTestEvidence(a, b)})
	next := revisionTestPermit(2, 1, 2, "pf-successor", revisionTestDigest("2"))
	succeeding := OPNsenseAssignment{Permit: next, Rules: []domain.OPNsenseRuleEvidence{revisionTestEvidence(b, c)},
		Ingress: []opnsense.IngressIdentity{{Device: "epair0a", Source: netip.MustParseAddr("192.0.2.42")}}}
	if !advancingOPNsenseRevision(verified, succeeding) {
		t.Fatal("a verified revision did not accept its exact successor with the prior gateways as pre-state")
	}
	for _, test := range []struct {
		name   string
		mutate func(*opnsenseJournalRecord, *OPNsenseAssignment)
	}{
		{"unverified record", func(r *opnsenseJournalRecord, _ *OPNsenseAssignment) { r.Phase, r.Result = "prepared", nil }},
		{"missing recovery", func(r *opnsenseJournalRecord, _ *OPNsenseAssignment) { r.Recovery = nil }},
		{"skipped revision", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) { a.Permit.TargetRevision = 3 }},
		{"stale expected revision", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) { a.Permit.ExpectedCurrentRevision = 0 }},
		{"replayed operation", func(*opnsenseJournalRecord, *OPNsenseAssignment) {}},
		{"unchanged fence", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) { a.Permit.NodeFence = 1 }},
		{"skipped fence", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) { a.Permit.NodeFence = 3 }},
		{"same plan", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) { a.Permit.PlanHash = revisionTestDigest("1") }},
		{"other release", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) { a.Permit.ReleaseResourceID = "other" }},
		{"other authority epoch", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) { a.Permit.AuthorityEpoch = "other" }},
		{"drifted pre-state", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) {
			a.Rules[0].Rule.CurrentGateway = a.Rules[0].Rule.TargetGateway
		}},
		{"renamed lease", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) { a.Rules[0].Rule.Lease = "other-lease" }},
		{"extra rule", func(_ *opnsenseJournalRecord, a *OPNsenseAssignment) {
			a.Rules = append(a.Rules, revisionTestEvidence(b, c))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := succeeding
			candidate.Rules = []domain.OPNsenseRuleEvidence{succeeding.Rules[0]}
			record := verified
			if test.name == "replayed operation" {
				candidate.Permit.OperationID = verified.Permit.OperationID
			}
			test.mutate(&record, &candidate)
			if advancingOPNsenseRevision(record, candidate) {
				t.Fatal("an inexact successor revision was accepted")
			}
		})
	}
}

func TestAdvancingOPNsenseStagedRevision(t *testing.T) {
	a := revisionTestGateway("SWY_PACKET_A", "epair0a", "opt1", "198.51.100.14")
	b := revisionTestGateway("SWY_PACKET_B", "epair1a", "opt1", "198.51.101.15")
	previous := revisionTestVerified(revisionTestPermit(1, 0, 1, "pf-initial", revisionTestDigest("1")), []domain.OPNsenseRuleEvidence{revisionTestEvidence(a, b)})
	previous.StageStepID = revisionTestDigest("e")
	digest, err := digestOPNsenseStageValue(previous)
	if err != nil {
		t.Fatal(err)
	}
	next := OPNsenseAssignment{StageStepID: previous.StageStepID, StageAssignmentFence: 5, StagePredecessorNativeDigest: digest,
		Permit: revisionTestPermit(5, 1, 9, "pf-staged-skip", revisionTestDigest("2")), Rules: []domain.OPNsenseRuleEvidence{revisionTestEvidence(b, a)}}
	if !advancingOPNsenseRevision(previous, next) {
		t.Fatal("explicit staged predecessor could not skip unconfirmed assignments")
	}
	for _, mutate := range []func(*OPNsenseAssignment){
		func(a *OPNsenseAssignment) { a.StagePredecessorNativeDigest = revisionTestDigest("0") },
		func(a *OPNsenseAssignment) { a.StagePredecessorNativeDigest = "" },
		func(a *OPNsenseAssignment) { a.StageAssignmentFence = 1 },
		func(a *OPNsenseAssignment) { a.StageStepID = revisionTestDigest("0") },
		func(a *OPNsenseAssignment) { a.Permit.ExpectedCurrentRevision = 4 },
		func(a *OPNsenseAssignment) { a.Permit.NodeFence = 1 },
	} {
		candidate := next
		mutate(&candidate)
		if advancingOPNsenseRevision(previous, candidate) {
			t.Fatal("inexact staged predecessor advanced native state")
		}
	}
}
