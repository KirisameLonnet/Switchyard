//go:build linux

package etcd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/nodeenrollment"
)

func TestNodeEnrollmentGrantsSignedInventoryAndRotates(t *testing.T) {
	for _, platform := range []domain.NodeEnrollmentPlatform{domain.NodeEnrollmentLinux, domain.NodeEnrollmentOPNsense} {
		t.Run(string(platform), func(t *testing.T) {
			testNodeEnrollmentGrantsSignedInventoryAndRotates(t, platform)
		})
	}
}

func testNodeEnrollmentGrantsSignedInventoryAndRotates(t *testing.T, platform domain.NodeEnrollmentPlatform) {
	t.Helper()
	f := newInventoryAuthorityFixture(t)
	stagePlatform, otherPlatform := compiler.RoutePlatformLinux, compiler.RoutePlatformOPNsense
	if platform == domain.NodeEnrollmentOPNsense {
		f.source.Kind = domain.InventoryOPNsenseConfigd
		stagePlatform, otherPlatform = otherPlatform, stagePlatform
	}
	const actor = "enrollment-admin"
	tenant := f.scope.TenantID
	fence := publishEnrollmentGrant(t, f, actor)
	want := domain.NodeEnrollmentSpec{TenantID: tenant, Alias: "Dynamic router", NamespaceID: "root", Platform: platform, OperationID: uuid.NewString()}
	tokenHash := strings.Repeat("a", 64)
	created, createdNew, err := f.store.CreateNodeEnrollment(f.ctx, actor, fence, want, tokenHash)
	if err != nil || !createdNew || created.State(time.Now()) != "waiting" {
		t.Fatalf("enrollment creation failed: %t, %v", createdNew, err)
	}
	record, createdNew, err := f.store.CreateNodeEnrollment(f.ctx, actor, fence, want, strings.Repeat("b", 64))
	if err != nil || createdNew || record.ID != created.ID || record.CredentialSHA256 != tokenHash {
		t.Fatalf("enrollment retry replaced original credential: %t, %v", createdNew, err)
	}
	receiptKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := newEnrollmentTestIssuer(t)
	firstCSR := enrollmentTestCSR(t)
	firstDigest, firstIssue, err := issuer.PrepareCSR(firstCSR)
	if err != nil {
		t.Fatal(err)
	}
	receiptPublic := base64.RawURLEncoding.EncodeToString(receiptKey)
	redeem := func(ctx context.Context, platform domain.NodeEnrollmentPlatform, hash string) (domain.NodeEnrollment, error) {
		return f.store.RedeemNodeEnrollment(ctx, tenant, created.ID, hash, platform, receiptPublic, firstDigest, firstIssue)
	}
	if _, err := redeem(f.ctx, domain.NodeEnrollmentOpenWrt, tokenHash); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("incorrect platform accepted: %v", err)
	}
	if _, err := redeem(f.ctx, platform, strings.Repeat("b", 64)); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("wrong credential accepted: %v", err)
	}
	first, err := redeem(f.ctx, platform, tokenHash)
	if err != nil || first.CurrentCertificate == nil || first.ReceiptPublicKey != receiptPublic {
		t.Fatalf("certificate not admitted: %v", err)
	}
	retry, err := redeem(f.ctx, platform, tokenHash)
	if err != nil || retry.CurrentCertificate == nil || !bytes.Equal(first.CurrentCertificate.DER, retry.CurrentCertificate.DER) {
		t.Fatalf("certificate retry changed certificate: %v", err)
	}
	_, ready, err := f.store.ReadAuthorizedNodeEnrollment(f.ctx, tenant, first.ID, actor, fence)
	if err != nil || ready {
		t.Fatalf("pending census presented as ready: %v", err)
	}
	obs := f.observation(t, uuid.NewString(), "", 1, time.Now()).Observation
	obs.Scope.NodeRecoveryScope = first.Scope
	proof, err := domain.SignInventoryObservation(obs, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := first.CurrentCertificate.SHA256()
	if err := f.store.RecordEnrolledInventoryObservation(f.ctx, fingerprint, proof); err != nil {
		t.Fatal(err)
	}
	if _, ready, err = f.store.ReadAuthorizedNodeEnrollment(f.ctx, tenant, first.ID, actor, fence); err != nil || !ready {
		t.Fatalf("verified first observation not reflected: %v", err)
	}
	view, err := f.store.LookupInventoryObservation(f.ctx, obs.Scope, obs.Source)
	if err != nil || view.Freshness != domain.InventoryFresh {
		t.Fatalf("dynamic observation not readable: %v", err)
	}
	scope := stageProjectionScope(first.Scope, string(stagePlatform))
	stageStore, err := f.store.enrolledStageSigners(f.ctx, tenant, []compiler.StagedRouteScope{scope}, false)
	if err != nil {
		t.Fatal(err)
	}
	signer, found := stageStore.writer.head.routedSigner(first.Scope)
	_, globallyTrusted := f.store.writer.head.routedSigner(first.Scope)
	if !found || signer != first.ReceiptSigner() || globallyTrusted || stageStore.writer.digest != f.store.writer.digest {
		t.Fatal("staged receipt key was not restricted to the verified release")
	}
	if _, err := f.store.enrolledStageSigners(f.ctx, tenant,
		[]compiler.StagedRouteScope{stageProjectionScope(first.Scope, string(otherPlatform))}, false); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("enrolled worker was accepted as another platform: %v", err)
	}
	if _, err := f.store.EnrolledRouteStageStore(f.ctx, first.Scope, fingerprint); !errors.Is(err, domain.ErrRouteStageNotIssued) {
		t.Fatalf("enrolled worker without an assignment: %v", err)
	}
	if _, err := f.store.EnrolledRouteStageStore(f.ctx, f.scope.NodeRecoveryScope, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("enrolled worker reached an unrelated scope: %v", err)
	}
	secondCSR := enrollmentTestCSR(t)
	secondDigest, secondIssue, err := issuer.PrepareCSR(secondCSR)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.RedeemNodeEnrollment(f.ctx, tenant, first.ID, tokenHash, want.Platform, receiptPublic, secondDigest, secondIssue); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("redeemed credential admitted another CSR: %v", err)
	}
	second, err := f.store.RotateEnrolledNodeCertificate(f.ctx, fingerprint, secondDigest, secondIssue)
	if err != nil || second.CurrentCertificate == nil || second.PreviousCertificate != fingerprint || second.ReceiptPublicKey != receiptPublic {
		t.Fatalf("TLS rotation did not preserve receipt identity: %v", err)
	}
	if _, err := f.store.LookupEnrolledNodeCertificate(f.ctx, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("old certificate still authorized: %v", err)
	}
	if _, err := stageStore.txn(f.ctx).Then(clientv3.OpGet(routeStageAssignmentKey(f.root, first.Scope))).Commit(); err == nil {
		t.Fatal("pinned staged execution survived certificate rotation")
	}
	if _, err := f.store.EnrolledRouteStageStore(f.ctx, first.Scope, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("rotated certificate reached staged execution: %v", err)
	}
	if _, err := f.store.LookupEnrolledNodeCertificate(f.ctx, second.CurrentCertificate.SHA256()); err != nil {
		t.Fatalf("new certificate not admitted: %v", err)
	}
	if _, err := f.store.LookupServedNodeCertificate(f.ctx, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("old certificate still served: %v", err)
	}
	if got, err := f.store.LookupServedNodeCertificate(f.ctx, second.CurrentCertificate.SHA256()); err != nil || got.Scope != first.Scope {
		t.Fatalf("rotated certificate not served: %v", err)
	}
	if err := f.store.RecordEnrolledInventoryObservation(f.ctx, fingerprint, proof); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("old certificate replayed native observation: %v", err)
	}
	if got, err := f.store.RotateEnrolledNodeCertificate(f.ctx, fingerprint, secondDigest, secondIssue); err != nil ||
		got.CurrentCertificate == nil || !bytes.Equal(got.CurrentCertificate.DER, second.CurrentCertificate.DER) {
		t.Fatalf("exact retry did not recover the rotation result: %v", err)
	}

	want.OperationID = uuid.NewString()
	waiting, _, err := f.store.CreateNodeEnrollment(f.ctx, actor, fence, want, tokenHash)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := f.store.CancelNodeEnrollment(f.ctx, tenant, waiting.ID, actor, fence)
	if err != nil || !cancelled.Cancelled {
		t.Fatalf("cancellation failed: %v", err)
	}
	if _, err := f.store.RedeemNodeEnrollment(f.ctx, tenant, waiting.ID, tokenHash, want.Platform, receiptPublic, secondDigest, secondIssue); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("cancelled credential redeemed: %v", err)
	}
}

func publishEnrollmentGrant(t *testing.T, f inventoryAuthorityFixture, actor string) domain.AuthFencePreconditions {
	t.Helper()
	tenant := f.scope.TenantID
	commit := commitpolicy.Snapshot{Schema: commitpolicy.MutationSnapshotSchema, Tenant: tenant, Version: "v1", Complete: true, Grants: []commitpolicy.Grant{
		{Actor: actor, Resource: tenant, Operation: domain.AuthOperationNodeEnrollment},
	}}
	read := policy.Snapshot{Tenant: tenant, Version: "v1", Complete: true, Grants: []policy.Grant{}}
	descriptor, err := authorizer.DescribeSnapshot(1, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	fence := domain.AuthFence{TenantID: tenant, AuthorityEpoch: f.head.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: tenant}, 0, "")
	prefix := f.root + "/tenants/" + component(tenant) + "/auth/snapshots/"
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(keys.epoch, f.head.Epoch),
		clientv3.OpPut(prefix+"commit-intent", encode(commit)), clientv3.OpPut(prefix+"inventory-read", encode(read))).Commit(); err != nil {
		t.Fatal(err)
	}
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := auth.AuthorizeNodeEnrollment(f.ctx, actor, tenant)
	if err != nil {
		t.Fatal(err)
	}
	use := domain.AuthUseRequest{TenantID: tenant, ActorID: actor, ResourceID: tenant, Operation: domain.AuthOperationNodeEnrollment}
	comparisons, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	return comparisons
}

func newEnrollmentTestIssuer(t *testing.T) *nodeenrollment.Issuer {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test enrollment CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(14 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodeenrollment.NewIssuer(tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func enrollmentTestCSR(t *testing.T) []byte {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}
