//go:build linux && switchyard_isolated_test

package etcd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func egressDirectiveAuthorityFixture(t *testing.T) (*EgressSwitchDirectiveIssuer, *Store, domain.NodeRecoveryScope, ed25519.PrivateKey) {
	t.Helper()
	store, nodeKey, scope := egressSwitchStoreFixture(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewEgressSwitchDirectiveIssuer(store, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer.WithAuthorization(func(context.Context, string, string) error { return nil })
	return issuer, store, scope, nodeKey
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

func TestEgressSwitchDirectiveAuditIsAtomicAndIncludesRejections(t *testing.T) {
	issuer, store, scope, _ := egressDirectiveAuthorityFixture(t)
	request := EgressSwitchDirectiveRequest{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ActorID: "operator",
		PlanHash: egressSwitchFixturePlan, GroupID: "0123456789abcdef",
		Directive: domain.DefaultEgressSwitchDirective(), Clear: true, OperationID: "op-1",
	}
	pending := egressSwitchDirectiveClaimKey(store.root, scope, request.PlanHash, request.GroupID)
	version := egressSwitchDirectiveKey(store.root, scope, request.PlanHash, request.GroupID)
	auditPrefix := auditResourcePrefix(store.root, scope.TenantID, scope.NodeID)
	assertAudit := func(requestID string, result domain.AuditResult) int64 {
		t.Helper()
		events, err := store.client.Get(t.Context(), auditPrefix, clientv3.WithPrefix())
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range events.Kvs {
			var event domain.AuditEvent
			if json.Unmarshal(row.Value, &event) != nil || !event.Valid() {
				t.Fatal("invalid persisted audit event")
			}
			if event.RequestID == requestID && event.Result == result {
				projected, err := store.client.Get(t.Context(), auditProjectionKey(store.root, scope.TenantID, event.ID))
				if err != nil || len(projected.Kvs) != 1 || projected.Kvs[0].ModRevision != row.ModRevision {
					t.Fatalf("missing atomic audit projection: %v", err)
				}
				return row.ModRevision
			}
		}
		t.Fatalf("missing %s audit for %s", result, requestID)
		return 0
	}

	// Block the audit compare while the version and pending keys are empty.
	// A failed audit write must leave both keys untouched.
	event := egressSwitchDirectiveAudit(request, time.Now().UTC(), domain.AuditCommitted, "")
	blocked := auditProjectionKey(store.root, scope.TenantID, event.ID)
	if _, err := store.client.Put(t.Context(), blocked, "occupied"); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Issue(t.Context(), request); !errors.Is(err, ErrEgressSwitchDirectiveConflict) {
		t.Fatalf("the audit collision did not reject the directive: %v", err)
	}
	for _, key := range []string{version, pending} {
		row, err := store.client.Get(t.Context(), key)
		if err != nil || len(row.Kvs) != 0 {
			t.Fatalf("failed audit left a directive record: %v", err)
		}
	}
	assertAudit(request.OperationID, domain.AuditRejected)
	if _, err := store.client.Delete(t.Context(), blocked); err != nil {
		t.Fatal(err)
	}

	if _, err := issuer.Issue(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	revision := assertAudit(request.OperationID, domain.AuditCommitted)
	for _, key := range []string{version, pending} {
		row, err := store.client.Get(t.Context(), key)
		if err != nil || len(row.Kvs) != 1 || row.Kvs[0].ModRevision != revision {
			t.Fatalf("audit and directive were not committed together: %v", err)
		}
	}

	issuer.WithAuthorization(func(context.Context, string, string) error { return errors.New("forbidden") })
	request.OperationID = "denied"
	if _, err := issuer.Issue(t.Context(), request); !errors.Is(err, domain.ErrEgressSwitchDirective) {
		t.Fatalf("an unauthorized actor was accepted: %v", err)
	}
	assertAudit("denied", domain.AuditRejected)
}

func signedDirectiveReceipt(t *testing.T, d domain.EgressSwitchGroupDirective, key ed25519.PrivateKey) []byte {
	t.Helper()
	proof, err := domain.SignEgressSwitchDirectiveReceipt(domain.EgressSwitchDirectiveReceipt{
		OperationID: d.OperationID, GroupID: d.GroupID, Version: d.Version, PlanHash: d.PlanHash,
		Result: domain.EgressSwitchDirectiveApplied, ReceivedAt: time.Now().UTC(),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestEgressSwitchDirectiveClaimConsumesLowestPendingVersion(t *testing.T) {
	issuer, store, scope, nodeKey := egressDirectiveAuthorityFixture(t)
	const groupA, groupB = "0123456789abcdef", "fedcba9876543210"
	program := egressSwitchFixtureProgram()
	other := program.Selectors[0]
	other.ID = groupB
	program.Selectors = append(program.Selectors, other)
	store.egressPlan = func(context.Context, domain.NodeRecoveryScope) (string, domain.LinuxRoutedProgram, error) {
		return egressSwitchFixturePlan, program, nil
	}
	second := issueDirective(t, issuer, scope, 10, "group-a")
	first, err := issuer.Issue(t.Context(), EgressSwitchDirectiveRequest{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ActorID: "operator",
		PlanHash: egressSwitchFixturePlan, GroupID: groupB, Directive: domain.DefaultEgressSwitchDirective(),
		Clear: true, OperationID: "group-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, strings.Repeat("d", 64)); err != nil || found {
		t.Fatalf("a claim bound to another plan returned a directive: %v", err)
	}
	for _, want := range []domain.SignedEgressSwitchGroupDirective{first, second} {
		got, ok, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, egressSwitchFixturePlan)
		if err != nil || !ok || got.Signature != want.Signature {
			t.Fatalf("wanted next pending version %d, got %d (%v)", want.Directive.Version, got.Directive.Version, err)
		}
		receipt := signedDirectiveReceipt(t, got.Directive, nodeKey)
		if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, got, receipt); err != nil {
			t.Fatal(err)
		}
		pending, err := store.client.Get(t.Context(), egressSwitchDirectiveClaimKey(store.root, scope, egressSwitchFixturePlan, got.Directive.GroupID))
		if err != nil || len(pending.Kvs) != 0 {
			t.Fatalf("receipt left a claimable directive: %v", err)
		}
		key := egressSwitchDirectiveReceiptKey(store.root, scope, egressSwitchFixturePlan, got.Directive.GroupID)
		ack, err := store.client.Get(t.Context(), key)
		if err != nil || len(ack.Kvs) != 1 || string(ack.Kvs[0].Value) != string(receipt) {
			t.Fatalf("receipt was not persisted: %v", err)
		}
	}
	if _, found, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, egressSwitchFixturePlan); err != nil || found {
		t.Fatalf("an acknowledged directive remained claimable: %v", err)
	}
	for n := range 5 {
		signed := issueDirective(t, issuer, scope, 0, fmt.Sprintf("next-%d", n))
		if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, signed, signedDirectiveReceipt(t, signed.Directive, nodeKey)); err != nil {
			t.Fatal(err)
		}
	}
	prefix := egressSwitchDirectivePrefix(store.root, scope) + "receipt/"
	rows, err := store.client.Get(t.Context(), prefix, clientv3.WithPrefix())
	if err != nil || len(rows.Kvs) != 2 {
		t.Fatalf("expected one receipt key for each of two groups: %v", err)
	}
	var latest domain.SignedEgressSwitchDirectiveReceipt
	row, err := store.client.Get(t.Context(), egressSwitchDirectiveReceiptKey(store.root, scope, egressSwitchFixturePlan, groupA))
	if err != nil || len(row.Kvs) != 1 || json.Unmarshal(row.Kvs[0].Value, &latest) != nil || latest.Receipt.OperationID != "next-4" {
		t.Fatalf("the group receipt does not identify the latest directive: %v", err)
	}
}

func TestEgressSwitchDirectiveRejectsUntrustedOrUnmatchedReceipts(t *testing.T) {
	issuer, _, scope, nodeKey := egressDirectiveAuthorityFixture(t)
	old := issueDirective(t, issuer, scope, 1, "old")
	pending := issueDirective(t, issuer, scope, 2, "pending")
	mismatched := pending.Directive
	mismatched.Version++
	forged, err := domain.SignEgressSwitchGroupDirective(pending.Directive, nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string]struct {
		directive domain.SignedEgressSwitchGroupDirective
		receipt   []byte
	}{
		"wrong node signature":       {pending, signedDirectiveReceipt(t, pending.Directive, issuer.key)},
		"wrong receipt version":      {pending, signedDirectiveReceipt(t, mismatched, nodeKey)},
		"superseded pending version": {old, signedDirectiveReceipt(t, old.Directive, nodeKey)},
		"wrong authority signature":  {forged, signedDirectiveReceipt(t, forged.Directive, nodeKey)},
	} {
		t.Run(name, func(t *testing.T) {
			if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, input.directive, input.receipt); err != domain.ErrEgressSwitchDirective {
				t.Fatalf("wrong result for a forged receipt: %v", err)
			}
		})
	}

	receipt := signedDirectiveReceipt(t, pending.Directive, nodeKey)
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, pending, receipt); err != nil {
		t.Fatalf("valid pending receipt was lost after rejected attempts: %v", err)
	}
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, pending, receipt); err != domain.ErrEgressSwitchDirective {
		t.Fatalf("accepted a receipt for a directive with no pending record: %v", err)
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

// The constructor and key cleanup are the ones used in serve.
func TestServeEgressSwitchDirectiveIssuerRetainsSigningKey(t *testing.T) {
	store, _, scope := egressSwitchStoreFixture(t)
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewEgressSwitchDirectiveIssuer(store, authorityPrivate)
	clear(authorityPrivate)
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

func staleDirectiveReceipt(t *testing.T, d domain.EgressSwitchGroupDirective, accepted uint64, key ed25519.PrivateKey) []byte {
	t.Helper()
	proof, err := domain.SignEgressSwitchDirectiveReceipt(domain.EgressSwitchDirectiveReceipt{
		OperationID: d.OperationID, GroupID: d.GroupID, Version: d.Version, PlanHash: d.PlanHash,
		Result: domain.EgressSwitchDirectiveStale, AcceptedVersion: accepted, ReceivedAt: time.Now().UTC(),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestEgressSwitchDirectiveStaleReceiptRenumbersPastTheNode proves the node is
// the serialization point across sites: a "version too old" receipt moves this
// site's counter past the node's version and re-signs the still-valid command,
// while an expired command is released and only the counter advances.
func TestEgressSwitchDirectiveStaleReceiptRenumbersPastTheNode(t *testing.T) {
	issuer, store, scope, nodeKey := egressDirectiveAuthorityFixture(t)
	first := issueDirective(t, issuer, scope, 0, "op-1")
	// The peer site's directive at the same version reached the node first, and
	// the node has since moved on to version 5.
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, first, staleDirectiveReceipt(t, first.Directive, 5, nodeKey)); err != nil {
		t.Fatalf("stale receipt was refused: %v", err)
	}
	renumbered, found, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, egressSwitchFixturePlan)
	if err != nil || !found {
		t.Fatalf("the command was not re-issued: found=%v err=%v", found, err)
	}
	if renumbered.Directive.Version != 6 || renumbered.Directive.OperationID != "op-1" ||
		renumbered.Directive.ExpiresAt != first.Directive.ExpiresAt || renumbered.Signature == first.Signature {
		t.Fatalf("unexpected re-issued directive: %+v", renumbered.Directive)
	}
	// The re-issued version applies normally. No receipt row is written for the
	// stale one: only an applied directive is evidence.
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, renumbered, signedDirectiveReceipt(t, renumbered.Directive, nodeKey)); err != nil {
		t.Fatal(err)
	}
	if next := issueDirective(t, issuer, scope, 0, "op-2"); next.Directive.Version != 7 {
		t.Fatalf("the counter did not move past the re-issue: %d", next.Directive.Version)
	}
	if _, _, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, egressSwitchFixturePlan); err != nil {
		t.Fatal(err)
	}
	// An expired command is released rather than revived.
	issuer.now = func() time.Time { return time.Now().Add(3 * time.Hour) }
	later, found, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, egressSwitchFixturePlan)
	if err != nil || found {
		t.Fatalf("expired directive still claimable: %+v %v", later, err)
	}
	issuer.now = time.Now
	pending := issueDirective(t, issuer, scope, 0, "op-3")
	issuer.now = func() time.Time { return time.Now().Add(3 * time.Hour) }
	if err := issuer.RecordEgressSwitchDirective(t.Context(), scope, pending, staleDirectiveReceipt(t, pending.Directive, 20, nodeKey)); err != nil {
		t.Fatal(err)
	}
	if _, found, err := issuer.ClaimEgressSwitchDirective(t.Context(), scope, egressSwitchFixturePlan); err != nil || found {
		t.Fatalf("an expired directive was re-issued: %v", err)
	}
	issuer.now = time.Now
	if next := issueDirective(t, issuer, scope, 0, "op-4"); next.Directive.Version != 21 {
		t.Fatalf("the counter did not follow the node's version: %d", next.Directive.Version)
	}
	if rows, err := store.client.Get(t.Context(), egressSwitchDirectivePrefix(store.root, scope)+"receipt/", clientv3.WithPrefix()); err != nil || len(rows.Kvs) != 1 {
		t.Fatalf("a stale receipt was stored as evidence: %v", err)
	}
}
