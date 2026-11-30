package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"testing"

	"switchyard/internal/domain"
)

func TestRoleBindingPolicyUsesPinnedVersionAndNativeBoundaries(t *testing.T) {
	b, err := ParseRoleBindingIntent("tenant", []byte(roleBindingTestDocument()))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"selected","order":10,"match":{"destinations":["8.8.8.8/32"]},"action":{"kind":"route","egress":"primary","alternatives":["backup"]}},{"id":"never-fall-through","order":20,"match":{},"action":{"kind":"route","egress":"other"}}]}`)
	sum := sha256.Sum256(raw)
	b.Policy.Digest = hex.EncodeToString(sum[:])
	reference := *b.Policy
	policy := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "caller-verified-package-version", Digest: reference.Digest, Content: raw}
	flow := domain.Flow{Source: netip.MustParseAddr("192.0.2.10"), Destination: netip.MustParseAddr("8.8.8.8")}
	result, err := EvaluateRoleBindingPolicy(b, b.Subject, reference, policy, flow, map[string]bool{"primary": false, "backup": true, "other": true})
	if err != nil || result.Decision == nil || result.Decision.Egress != "backup" || result.Policy.Revision != 4 || result.Disposition != domain.RoleBindingDestinationManaged {
		t.Fatalf("bound policy: %+v %v", result, err)
	}
	blocked, err := EvaluateRoleBindingPolicy(b, b.Subject, reference, policy, flow, map[string]bool{"primary": false, "backup": false, "other": true})
	if err != nil || blocked.Decision == nil || blocked.Decision.Reason != domain.ReasonUnavailable || blocked.Decision.RuleID != "selected" {
		t.Fatalf("binding bypassed matched action: %+v %v", blocked, err)
	}
	flow.Destination = netip.MustParseAddr("203.0.113.10")
	local, err := EvaluateRoleBindingPolicy(b, b.Subject, reference, policy, flow, nil)
	if err != nil || local.Disposition != domain.RoleBindingDestinationNative || local.Decision != nil || local.Policy != nil {
		t.Fatalf("public-address LAN became policy traffic: %+v %v", local, err)
	}
	flow.Destination = netip.MustParseAddr("8.8.8.8")
	other := b.Subject
	other.IngressPointID = "another-point"
	native, err := EvaluateRoleBindingPolicy(b, other, reference, policy, flow, nil)
	if err != nil || native.Disposition != domain.RoleBindingDestinationNative || native.Decision != nil {
		t.Fatalf("another point inherited policy: %+v %v", native, err)
	}
	reference.Revision++
	if _, err := EvaluateRoleBindingPolicy(b, b.Subject, reference, policy, flow, nil); err == nil {
		t.Fatal("template update replaced the pinned version")
	}
	reference = *b.Policy
	policy.Content = append(append([]byte{}, raw...), byte(' '))
	if _, err := EvaluateRoleBindingPolicy(b, b.Subject, reference, policy, flow, nil); err == nil {
		t.Fatal("changed package bytes retained the pinned digest")
	}
}
