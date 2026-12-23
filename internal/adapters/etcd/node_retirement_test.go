//go:build linux

package etcd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestNodeRetirementDisablesOnlyExactUnusedEnrollment(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	const actor = "node-admin"
	tenant := f.scope.TenantID
	fence := publishEnrollmentGrant(t, f, actor)
	issuer := newEnrollmentTestIssuer(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	register := func(operation string) domain.NodeEnrollment {
		t.Helper()
		spec := domain.NodeEnrollmentSpec{TenantID: tenant, Alias: "Same test relay", NamespaceID: "root", Platform: domain.NodeEnrollmentLinux, OperationID: operation}
		hash := strings.Repeat("a", 64)
		created, _, err := f.store.CreateNodeEnrollment(f.ctx, actor, fence, spec, hash)
		if err != nil {
			t.Fatal(err)
		}
		digest, issue, err := issuer.PrepareCSR(enrollmentTestCSR(t))
		if err != nil {
			t.Fatal(err)
		}
		registered, err := f.store.RedeemNodeEnrollment(f.ctx, tenant, created.ID, hash, spec.Platform, base64.RawURLEncoding.EncodeToString(public), digest, issue)
		if err != nil {
			t.Fatal(err)
		}
		return registered
	}
	first, second := register("test-relay-first"), register("test-relay-second")
	observation := f.observation(t, "360c05a6-bbf0-4620-a202-bcf28e6f9160", "", 1, time.Now()).Observation
	observation.Scope.NodeRecoveryScope = first.Scope
	observationProof, err := domain.SignInventoryObservation(observation, private)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordEnrolledInventoryObservation(f.ctx, first.CurrentCertificate.SHA256(), observationProof); err != nil {
		t.Fatal(err)
	}
	static, err := f.store.PreviewNodeRetirement(f.ctx, f.scope.NodeRecoveryScope, actor, fence)
	if err != nil || len(static.Blockers) != 1 || static.Blockers[0].Reason != "operator-managed" || static.PlanDigest != "" {
		t.Fatalf("static signer bypassed offline cleanup boundary: %+v %v", static, err)
	}
	preview, err := f.store.PreviewNodeRetirement(f.ctx, first.Scope, actor, fence)
	if err != nil || preview.PlanDigest == "" || len(preview.Blockers) != 0 {
		t.Fatalf("read-only observation blocked an unused node: %+v %v", preview, err)
	}
	wrongNamespace := first.Scope
	wrongNamespace.NamespaceID = "another"
	if _, err := f.store.PreviewNodeRetirement(f.ctx, wrongNamespace, actor, fence); !errors.Is(err, domain.ErrNodeRetirementNotFound) {
		t.Fatalf("another namespace resolved to the same enrollment: %v", err)
	}
	request := domain.NodeRetirementRequest{Scope: first.Scope, PlanDigest: preview.PlanDigest, OperationID: "retire-one-relay"}
	history := routeStageAssignmentKey(f.root, first.Scope)
	if _, err := f.primary.Put(f.ctx, history, `{"notAnInstallationReceipt":true}`); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RetireNode(f.ctx, request, actor, fence); !errors.Is(err, domain.ErrNodeRetirementBlocked) {
		t.Fatalf("new native history was ignored after preflight: %v", err)
	}
	if _, err := f.primary.Delete(f.ctx, history); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RetireNode(f.ctx, request, actor, fence); err != nil {
		t.Fatalf("retire unused enrollment: %v", err)
	}
	if _, err := f.store.LookupServedNodeCertificate(f.ctx, first.CurrentCertificate.SHA256()); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("retired node still served: %v", err)
	}
	if _, err := f.store.LookupEnrolledNodeCertificate(f.ctx, first.CurrentCertificate.SHA256()); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("retired certificate remained admitted: %v", err)
	}
	if _, err := f.store.LookupEnrolledNodeCertificate(f.ctx, second.CurrentCertificate.SHA256()); err != nil {
		t.Fatalf("the other node with the same name was disabled: %v", err)
	}
	if err := f.store.RetireNode(f.ctx, request, actor, fence); err != nil {
		t.Fatalf("retirement did not replay its exact outcome: %v", err)
	}
	request.PlanDigest = strings.Repeat("b", 64)
	if err := f.store.RetireNode(f.ctx, request, actor, fence); !errors.Is(err, domain.ErrNodeRetirementChanged) {
		t.Fatalf("retirement replay accepted a modified plan: %v", err)
	}
	disabled, _, err := f.store.ReadAuthorizedNodeEnrollment(f.ctx, tenant, first.ID, actor, fence)
	if err != nil || !disabled.Disabled || disabled.ReceiptPublicKey != first.ReceiptPublicKey {
		t.Fatalf("retirement discarded enrollment history: %+v %v", disabled, err)
	}
}
