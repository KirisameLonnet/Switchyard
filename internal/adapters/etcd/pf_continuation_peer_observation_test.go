package etcd

import (
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestRetainedOpenWrtReturnRequiresExactActivatedPin(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "openwrt", NamespaceID: "root"}
	assignment := domain.RouteStageAssignment{Scope: scope, Platform: "openwrt", Fence: 1,
		Release: domain.RouteStageRelease{ResourceID: "mesh", WorkID: "work", Revision: 1, InputGeneration: 1}}
	prepared := domain.RouteStagePermit{Assignment: assignment, AttemptFence: 1,
		Target: domain.RouteStageIdentity{Scope: scope, Platform: "openwrt", StepID: "return", Stage: domain.PrepareReturn}}
	pin := domain.RouteStagePin{Identity: prepared.Target, AssignmentFence: 1, AttemptFence: 1, ReadyRevision: 12, ReceiptDigest: "signed-return"}
	active := domain.RouteStagePermit{Assignment: assignment,
		Target:        domain.RouteStageIdentity{Scope: scope, Platform: "openwrt", StepID: "active", Stage: domain.ActivateIngress},
		Prerequisites: []domain.RouteStagePin{pin}}
	if !retainedOpenWrtReturnMatches(active, prepared, pin) {
		t.Fatal("same release and exact return pin must match")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*domain.RouteStagePermit, *domain.RouteStagePermit, *domain.RouteStagePin)
	}{
		{"different public release", func(a, _ *domain.RouteStagePermit, _ *domain.RouteStagePin) { a.Assignment.Release.WorkID = "other" }},
		{"different input generation", func(a, _ *domain.RouteStagePermit, _ *domain.RouteStagePin) { a.Assignment.Release.InputGeneration++ }},
		{"unreferenced preparation", func(a, _ *domain.RouteStagePermit, _ *domain.RouteStagePin) { a.Prerequisites = nil }},
		{"different return program", func(_, p *domain.RouteStagePermit, _ *domain.RouteStagePin) { p.Target.ProgramDigest = "changed" }},
		{"different ready revision", func(_, _ *domain.RouteStagePermit, pin *domain.RouteStagePin) { pin.ReadyRevision++ }},
		{"different receipt", func(_, _ *domain.RouteStagePermit, pin *domain.RouteStagePin) { pin.ReceiptDigest = "changed" }},
		{"different attempt", func(_, p *domain.RouteStagePermit, _ *domain.RouteStagePin) { p.AttemptFence++ }},
		{"different scope", func(a, _ *domain.RouteStagePermit, _ *domain.RouteStagePin) { a.Target.Scope.NodeID = "other" }},
		{"not an activation", func(a, _ *domain.RouteStagePermit, _ *domain.RouteStagePin) { a.Target.Stage = domain.ProtectIngress }},
		{"protect is not return", func(a, p *domain.RouteStagePermit, pin *domain.RouteStagePin) {
			p.Target.Stage = domain.ProtectIngress
			pin.Identity = p.Target
			a.Prerequisites[0] = *pin
		}},
		{"egress is not return", func(a, p *domain.RouteStagePermit, pin *domain.RouteStagePin) {
			p.Target.Stage = domain.PrepareEgress
			pin.Identity = p.Target
			a.Prerequisites[0] = *pin
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, p, selected := active, prepared, pin
			a.Prerequisites = slices.Clone(active.Prerequisites)
			tc.mutate(&a, &p, &selected)
			if retainedOpenWrtReturnMatches(a, p, selected) {
				t.Fatal("accepted a changed activation or return pin")
			}
		})
	}
}
