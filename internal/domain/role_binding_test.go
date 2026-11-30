package domain

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func roleBindingFixture(t *testing.T) (RoleBindingIntent, InventoryObservationView, InventoryInterfaceConfirmation, time.Time) {
	t.Helper()
	request, proof, now, _ := confirmationFixture(t)
	c, err := BuildInventoryInterfaceConfirmation(request, proof, "operator", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	b := RoleBindingIntent{SchemaVersion: RoleBindingIntentVersion, Subject: RoleBindingSubject{TenantID: request.Reference.Scope.TenantID, NodeID: request.Reference.Scope.NodeID, IngressPointID: request.Reference.Scope.IngressPointID, SubjectID: "local-role"}, Managed: true,
		Policy:     &RoleBindingPolicy{TenantID: request.Reference.Scope.TenantID, ResourceID: "policy-package", Revision: 7, Digest: strings.Repeat("a", 64)},
		Management: &RoleBindingManagement{Interface: request.Reference, ConfirmationRevision: 1, Visibility: SubjectIndividual, InternetDestinations: []netip.Prefix{netip.MustParsePrefix("::/0"), netip.MustParsePrefix("0.0.0.0/0")}, InternalDestinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}, ManagementDestinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}}}
	return b, InventoryObservationView{Freshness: InventoryFresh, LastObservation: &proof}, c, now
}

func TestRoleBindingChangeKeepsLocalRoleAndPinnedPolicy(t *testing.T) {
	b, _, _, _ := roleBindingFixture(t)
	change, err := AssessRoleBindingChange(nil, 0, b)
	if err != nil || change.Kind != RoleBindingBind || change.AfterPolicy == nil || change.AfterPolicy.Revision != 7 || change.AfterManagement == nil || !change.RetainsNativeOutsideScope {
		t.Fatalf("binding change: %+v %v", change, err)
	}
	digest, _ := b.Digest()
	current := &RoleBindingVersion{Revision: 1, Digest: digest, Intent: b}
	unchanged, err := AssessRoleBindingChange(current, 1, b)
	if err != nil || unchanged.Kind != RoleBindingNoChange {
		t.Fatalf("stable intent: %+v %v", unchanged, err)
	}
	other, _ := b.Canonical()
	other.Policy.Revision = 8
	other.Policy.Digest = strings.Repeat("b", 64)
	rebound, err := AssessRoleBindingChange(current, 1, other)
	if err != nil || rebound.Kind != RoleBindingRebind || rebound.BeforePolicy.Revision != 7 || rebound.AfterPolicy.Revision != 8 || b.Policy.Revision != 7 {
		t.Fatalf("template revision changed old binding: %+v %v", rebound, err)
	}
	other, _ = b.Canonical()
	other.Management.InternetDestinations = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	scope, err := AssessRoleBindingChange(current, 1, other)
	if err != nil || scope.Kind != RoleBindingScopeChange || slices.Equal(scope.BeforeManagement.InternetDestinations, scope.AfterManagement.InternetDestinations) {
		t.Fatalf("scope difference lost: %+v %v", scope, err)
	}
	unbound := RoleBindingIntent{SchemaVersion: RoleBindingIntentVersion, Subject: b.Subject}
	removed, err := AssessRoleBindingChange(current, 1, unbound)
	if err != nil || removed.Kind != RoleBindingUnbind || !removed.RestoresNativeWithinPreviousScope || removed.AfterPolicy != nil || removed.BeforePolicy == nil || removed.ExistingConnections != "preserve-until-closed-or-explicit-drain" {
		t.Fatalf("unbind omitted native restoration or connection policy: %+v %v", removed, err)
	}
	if _, err := AssessRoleBindingChange(current, 2, b); !errors.Is(err, ErrRoleBindingRevision) {
		t.Fatalf("accepted concurrent revision: %v", err)
	}
	other, _ = b.Canonical()
	other.Subject.IngressPointID = "another-point"
	other.Management.Interface.Scope.IngressPointID = other.Subject.IngressPointID
	if RoleBindingResourceID(other.Subject) == RoleBindingResourceID(b.Subject) {
		t.Fatal("points share binding resource")
	}
	if _, err := AssessRoleBindingChange(current, 1, other); err == nil {
		t.Fatal("moved a binding across points")
	}
	change.AfterPolicy.Revision = 42
	change.AfterManagement.InternetDestinations[0] = netip.MustParsePrefix("192.0.2.0/24")
	if b.Policy.Revision != 7 || b.Management.InternetDestinations[0] != netip.MustParsePrefix("::/0") {
		t.Fatal("difference retained mutable caller-owned data")
	}
}

func TestRoleBindingDestinationPreservesExplicitNativeBoundaries(t *testing.T) {
	b, _, _, _ := roleBindingFixture(t)
	for _, test := range []struct {
		address string
		want    RoleBindingDestinationDisposition
	}{{"8.8.8.8", RoleBindingDestinationManaged}, {"2001:db8:2::1", RoleBindingDestinationManaged}, {"203.0.113.42", RoleBindingDestinationNative}, {"2001:db8:1::42", RoleBindingDestinationNative}, {"198.51.100.1", RoleBindingDestinationNative}, {"10.0.0.1", RoleBindingDestinationManaged}} {
		got, err := RoleBindingDestination(b, b.Subject, netip.MustParseAddr(test.address))
		if err != nil || got != test.want {
			t.Fatalf("destination %s: %s %v", test.address, got, err)
		}
	}
	other := b.Subject
	other.IngressPointID = "another-point"
	if got, err := RoleBindingDestination(b, other, netip.MustParseAddr("8.8.8.8")); err != nil || got != RoleBindingDestinationNative {
		t.Fatalf("another point inherited policy: %s %v", got, err)
	}
	if _, err := RoleBindingDestination(b, b.Subject, netip.MustParseAddr("::ffff:8.8.8.8")); err == nil {
		t.Fatal("accepted ambiguous mapped family")
	}
}

func TestRoleBindingPinsCurrentConfirmationAndCanonicalScope(t *testing.T) {
	b, observation, confirmation, now := roleBindingFixture(t)
	if err := ValidateRoleBindingIdentity(b, observation, &confirmation, now); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRoleBindingIdentity(b, observation, &confirmation, now.Add(3*time.Minute)); !errors.Is(err, ErrRoleBindingFacts) {
		t.Fatalf("stale observation allowed binding: %v", err)
	}
	confirmation.Revision++
	if err := ValidateRoleBindingIdentity(b, observation, &confirmation, now); !errors.Is(err, ErrRoleBindingFacts) {
		t.Fatalf("new confirmation implicitly changed binding: %v", err)
	}
	other, _ := b.Canonical()
	slices.Reverse(other.Management.InternetDestinations)
	a, _ := b.Digest()
	c, _ := other.Digest()
	if a != c {
		t.Fatal("set ordering changes binding digest")
	}
	for _, edit := range []func(*RoleBindingIntent){
		func(b *RoleBindingIntent) { b.Policy.TenantID = "other" },
		func(b *RoleBindingIntent) { b.Management.Interface.Scope.IngressPointID = "another-point" },
		func(b *RoleBindingIntent) { b.Management.Visibility = SubjectVisibilityUnknown },
		func(b *RoleBindingIntent) { b.Management.InternetDestinations = []netip.Prefix{} },
		func(b *RoleBindingIntent) { b.Management.InternalDestinations = nil },
		func(b *RoleBindingIntent) {
			b.Management.InternalDestinations = append(b.Management.InternalDestinations, netip.MustParsePrefix("203.0.113.0/25"))
		},
	} {
		bad, _ := b.Canonical()
		edit(&bad)
		if bad.Valid() {
			t.Fatalf("accepted invalid binding: %+v", bad)
		}
	}
	unbound := RoleBindingIntent{SchemaVersion: RoleBindingIntentVersion, Subject: b.Subject}
	if err := ValidateRoleBindingIdentity(unbound, InventoryObservationView{Freshness: InventoryUnknown}, nil, now); err != nil {
		t.Fatalf("unbinding depends on former interface being online: %v", err)
	}
}
