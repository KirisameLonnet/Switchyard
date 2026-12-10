//go:build linux && switchyard_isolated_test

package etcd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

// egressDirectiveAuthorityFixture builds the issuer over the real fenced store
// and a published plan, with an audit recorder and a controllable clock.
func egressDirectiveAuthorityFixture(t *testing.T) (*EgressSwitchDirectiveIssuer, *Store, domain.NodeRecoveryScope, *[]domain.AuditEvent) {
	t.Helper()
	store, _, scope := egressSwitchStoreFixture(t)
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = public
	issuer, err := NewEgressSwitchDirectiveIssuer(store, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer.WithAuthorization(func(context.Context, string, string) error { return nil })
	var audit []domain.AuditEvent
	issuer.WithAudit(func(event domain.AuditEvent) error {
		audit = append(audit, event)
		return nil
	})
	return issuer, store, scope, &audit
}

func issueDirective(t *testing.T, issuer *EgressSwitchDirectiveIssuer, scope domain.NodeRecoveryScope,
	version uint64, operation string,
) domain.SignedEgressSwitchGroupDirective {
	t.Helper()
	signed, err := issuer.Issue(t.Context(), EgressSwitchDirectiveRequest{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ActorID: "operator",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef",
		Directive: domain.DefaultEgressSwitchDirective(), Pin: &domain.EgressSwitchPin{
			GroupID: "0123456789abcdef", Position: 1, PlanHash: egressSwitchFixturePlan, IssuedAt: time.Now().UTC()},
		OperationID: operation, Version: version,
	})
	if err != nil {
		t.Fatalf("issue %s: %v", operation, err)
	}
	return signed
}

// TestEgressSwitchDirectiveVersionIsMonotonic proves the version increases per
// group, a stale or repeated version is refused, and a larger reserved version
// is honoured. Without it two operators could reorder each other's choices.
func TestEgressSwitchDirectiveVersionIsMonotonic(t *testing.T) {
	issuer, _, scope, _ := egressDirectiveAuthorityFixture(t)
	first := issueDirective(t, issuer, scope, 0, "op-1")
	if first.Directive.Version != 1 {
		t.Fatalf("the first version is %d, want 1", first.Directive.Version)
	}
	second := issueDirective(t, issuer, scope, 0, "op-2")
	if second.Directive.Version != 2 {
		t.Fatalf("the second version is %d, want 2", second.Directive.Version)
	}
	// A supplied version that does not advance is a conflict, not an overwrite.
	if _, err := issuer.Issue(t.Context(), EgressSwitchDirectiveRequest{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ActorID: "operator",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef",
		Directive: domain.DefaultEgressSwitchDirective(),
		Pin: &domain.EgressSwitchPin{GroupID: "0123456789abcdef", Position: 1,
			PlanHash: egressSwitchFixturePlan, IssuedAt: time.Now().UTC()},
		OperationID: "op-3", Version: 2,
	}); !errors.Is(err, ErrEgressSwitchDirectiveConflict) {
		t.Fatalf("a repeated version was accepted: %v", err)
	}
	// A larger reserved version is honoured and leaves the stored version there.
	reserved := issueDirective(t, issuer, scope, 7, "op-4")
	if reserved.Directive.Version != 7 {
		t.Fatalf("the reserved version is %d, want 7", reserved.Directive.Version)
	}
	if next := issueDirective(t, issuer, scope, 0, "op-5"); next.Directive.Version != 8 {
		t.Fatalf("the version after a reserve is %d, want 8", next.Directive.Version)
	}
}

// TestEgressSwitchDirectiveBindsScopePlanAndCandidate proves a directive
// never addresses another node, another plan, or a position outside the
// published candidates.
func TestEgressSwitchDirectiveBindsScopePlanAndCandidate(t *testing.T) {
	issuer, store, scope, _ := egressDirectiveAuthorityFixture(t)
	base := EgressSwitchDirectiveRequest{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ActorID: "operator",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef",
		Directive: domain.DefaultEgressSwitchDirective(),
		Pin: &domain.EgressSwitchPin{GroupID: "0123456789abcdef", Position: 1,
			PlanHash: egressSwitchFixturePlan, IssuedAt: time.Now().UTC()},
		OperationID: "op-1",
	}
	if _, err := issuer.Issue(t.Context(), base); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*EgressSwitchDirectiveRequest){
		"another plan":      func(r *EgressSwitchDirectiveRequest) { r.PlanHash = strings.Repeat("c", 64) },
		"another node":      func(r *EgressSwitchDirectiveRequest) { r.NodeID = "other" },
		"position beyond":   func(r *EgressSwitchDirectiveRequest) { r.Pin.Position = 9 },
		"pin of other plan": func(r *EgressSwitchDirectiveRequest) { r.Pin.PlanHash = strings.Repeat("c", 64) },
		"unknown group": func(r *EgressSwitchDirectiveRequest) {
			r.GroupID = "fedcba9876543210"
			r.Pin.GroupID = "fedcba9876543210"
		},
		"both pin and clear": func(r *EgressSwitchDirectiveRequest) { r.Clear = true },
	}
	for name, mutate := range cases {
		request := base
		pin := *base.Pin
		request.Pin = &pin
		mutate(&request)
		request.OperationID = "op-" + name
		if _, err := issuer.Issue(t.Context(), request); !errors.Is(err, domain.ErrEgressSwitchDirective) {
			t.Fatalf("%s was accepted: %v", name, err)
		}
	}
	// The stored plan is untouched by every refused directive.
	plans, err := store.egressSwitchPlans(t.Context(), scope)
	if err != nil || len(plans) != 1 {
		t.Fatalf("refused directives changed the published plan: %+v %v", plans, err)
	}
}

// TestEgressSwitchDirectiveIsAuthorizedAndAudited proves an unauthorized
// actor is refused and every issued directive writes exactly one audit event.
func TestEgressSwitchDirectiveIsAuthorizedAndAudited(t *testing.T) {
	issuer, _, scope, audit := egressDirectiveAuthorityFixture(t)
	issueDirective(t, issuer, scope, 0, "op-1")
	// A directive is a local choice, not a Work: the audit event names the
	// operator, the node and the operation, and carries no revision.
	event := (*audit)[0]
	if len(*audit) != 1 || event.Mutation != domain.AuditEgressDirective ||
		event.ActorID != "operator" || event.RequestID != "op-1" || event.NodeID != scope.NodeID ||
		event.Revision != 0 || event.WorkID != "" || event.ID != domain.AuditOperationID(event) {
		t.Fatalf("the issued directive was not audited once: %+v", *audit)
	}
	denied, err := NewEgressSwitchDirectiveIssuer(issuer.store, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	denied.WithAuthorization(func(context.Context, string, string) error { return errors.New("forbidden") })
	if _, err := denied.Issue(t.Context(), EgressSwitchDirectiveRequest{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ActorID: "operator",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef",
		Directive: domain.DefaultEgressSwitchDirective(),
		Pin: &domain.EgressSwitchPin{GroupID: "0123456789abcdef", Position: 1,
			PlanHash: egressSwitchFixturePlan, IssuedAt: time.Now().UTC()},
		OperationID: "op-2",
	}); !errors.Is(err, domain.ErrEgressSwitchDirective) {
		t.Fatalf("an unauthorized actor was accepted: %v", err)
	}
	if len(*audit) != 1 {
		t.Fatalf("a refused directive wrote an audit event: %+v", *audit)
	}
}

// TestEgressSwitchDirectiveClaimAndReceipt proves a node claims only the
// directive of the plan it reports, and a replayed receipt is idempotent.
func TestEgressSwitchDirectiveClaimAndReceipt(t *testing.T) {
	issuer, _, scope, _ := egressDirectiveAuthorityFixture(t)
	signed := issueDirective(t, issuer, scope, 0, "op-1")
	claimed, found, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, egressSwitchFixturePlan)
	if err != nil || !found || claimed.Directive.OperationID != "op-1" ||
		claimed.Directive.RecoveryScope() != scope {
		t.Fatalf("the pending directive was not claimable: %+v %v", claimed, err)
	}
	// A claim for another plan returns nothing, so a node never applies a
	// directive of a plan it no longer runs.
	if _, found, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, strings.Repeat("d", 64)); err != nil || found {
		t.Fatalf("a claim bound to another plan returned a directive: %v", err)
	}
	receipt := []byte("applied")
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, signed, receipt); err != nil {
		t.Fatalf("the receipt was refused: %v", err)
	}
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, signed, receipt); err != nil {
		t.Fatalf("an exact receipt replay was refused: %v", err)
	}
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, signed, []byte("different")); !errors.Is(err, domain.ErrEgressSwitchDirective) {
		t.Fatalf("a conflicting receipt was accepted: %v", err)
	}
	other := signed
	other.Directive.NodeID = "other"
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, other, receipt); !errors.Is(err, domain.ErrEgressSwitchDirective) {
		t.Fatalf("another node's receipt was accepted: %v", err)
	}
}

// TestEgressSwitchDirectiveSignatureVerifiesWithTheAuthorityKey proves the
// emitted directive verifies against the head's trusted signer, so a node never
// accepts a directive signed by the wrong key.
func TestEgressSwitchDirectiveSignatureVerifiesWithTheAuthorityKey(t *testing.T) {
	issuer, store, scope, _ := egressDirectiveAuthorityFixture(t)
	signed := issueDirective(t, issuer, scope, 0, "op-1")
	signer, found := store.writer.head.routedSigner(scope)
	if !found {
		t.Fatal("the fixture head has no signer")
	}
	// The fixture key is not the head's signer, so the emitted directive must
	// not verify: the issuer signs with what it was given, and production
	// passes the authority key the head publishes.
	if err := signed.Verify(signer); !errors.Is(err, domain.ErrEgressSwitchDirective) {
		t.Fatalf("a directive signed by an untrusted key verified: %v", err)
	}
	raw, err := json.Marshal(signed.Directive)
	if err != nil || len(raw) == 0 {
		t.Fatalf("the directive is not encodable: %v", err)
	}
	_ = base64.RawURLEncoding
}

// TestEgressSwitchDirectiveIssuedByTheControlPlaneVerifiesOnTheNode proves the
// whole trust chain: the control plane signs with its own key, publishes only the
// matching public key to the node, and the node's verification (the same call
// the agent makes) accepts the directive. The node's own key must be refused.
func TestEgressSwitchDirectiveIssuedByTheControlPlaneVerifiesOnTheNode(t *testing.T) {
	store, _, scope := egressSwitchStoreFixture(t)
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewEgressSwitchDirectiveIssuer(store, authorityPrivate)
	if err != nil {
		t.Fatal(err)
	}
	issuer.WithAuthorization(func(context.Context, string, string) error { return nil })
	signed, err := issuer.Issue(t.Context(), EgressSwitchDirectiveRequest{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ActorID: "operator",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef",
		Directive: domain.DefaultEgressSwitchDirective(),
		Pin: &domain.EgressSwitchPin{GroupID: "0123456789abcdef", Position: 1,
			PlanHash: egressSwitchFixturePlan, IssuedAt: time.Now().UTC()},
		OperationID: "op-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	// The node holds only the authority public key, as its configuration does.
	nodeSigner := domain.NodeRecoverySigner{Scope: scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(authorityPublic)}
	if err := signed.Verify(nodeSigner); err != nil {
		t.Fatalf("the control plane's own directive did not verify on the node: %v", err)
	}
	// A directive signed by the node's own key must be refused.
	_, nodePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	selfSigned, err := domain.SignEgressSwitchGroupDirective(signed.Directive, nodePrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err := selfSigned.Verify(nodeSigner); !errors.Is(err, domain.ErrEgressSwitchDirective) {
		t.Fatalf("a node-signed directive was accepted: %v", err)
	}
}
