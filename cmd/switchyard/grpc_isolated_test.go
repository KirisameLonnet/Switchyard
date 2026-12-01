//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
)

type serveTestMachineCertificates struct {
	caPEM      string
	authorized tls.Certificate
	unassigned tls.Certificate
	expired    tls.Certificate
	bystander  tls.Certificate
}

func newServeTestMachineCertificates(t *testing.T) serveTestMachineCertificates {
	return newServeTestMachineCertificatesFor(t, time.Minute)
}

func newServeTestMachineCertificatesFor(t *testing.T, validFor time.Duration) serveTestMachineCertificates {
	t.Helper()
	now := time.Now().UTC()
	caPublic, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject:   pkix.Name{CommonName: "isolated control API client CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(max(time.Hour, validFor)), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPublic, caKey)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, expiry time.Time) tls.Certificate {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial),
			Subject: pkix.Name{CommonName: "isolated client"}, NotBefore: now.Add(-30 * time.Minute), NotAfter: expiry,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
	}
	return serveTestMachineCertificates{
		caPEM:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		authorized: issue(2, now.Add(validFor)), unassigned: issue(3, now.Add(validFor)), expired: issue(4, now.Add(-time.Minute)),
		bystander: issue(5, now.Add(validFor)),
	}
}

func serveTestGRPC(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, serverPEM []byte, machines serveTestMachineCertificates) {
	t.Helper()
	listeners := config.GRPC
	const tenant, resource = "tenant-grpc", "policy"
	const intent = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-grpc","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`
	actor := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
	change := grantadmin.Change{TenantID: tenant, OperationID: "machine-grant-1", Commit: []commitpolicy.Grant{
		{Actor: actor, Resource: resource, Operation: commitpolicy.OperationCommitIntent},
	}, Read: []policy.Grant{
		{Actor: actor, Resource: resource, Operation: controller.IntentReadOperation},
		{Actor: actor, Resource: resource, Operation: controller.WorkReadOperation},
	}}
	runServeTestAuthorize(t, ctx, dir, operator, change, 1)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverPEM) {
		t.Fatal("could not configure product server roots")
	}
	connect := func(address string, certificate *tls.Certificate) *grpc.ClientConn {
		t.Helper()
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
		if certificate != nil {
			// Send even the expired and foreign test credentials, so the
			// actual product listener must reject them during TLS.
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate, nil }
		}
		client, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		return client
	}
	releaseConn := connect(listeners.Release, &machines.authorized)
	release := v1.NewReleaseServiceClient(releaseConn)
	request := &v1.SubmitIntentRequest{
		TenantId: tenant, ResourceId: resource, RequestId: "machine-request", IdempotencyKey: "machine-key",
		Precondition: &v1.SubmitIntentRequest_CreateIfAbsent{CreateIfAbsent: true}, IntentJson: []byte(intent),
	}
	encoded, err := proto.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := protowire.AppendString(protowire.AppendTag(encoded, 1, protowire.BytesType), tenant)
	if _, err := release.SubmitIntent(ctx, request, grpc.ForceCodec(testWire{request: duplicate})); status.Code(err) != codes.Internal {
		t.Fatalf("duplicate wire field returned %v", err)
	}
	committed, err := release.SubmitIntent(ctx, request)
	if err != nil || committed.GetRevision() != 1 || committed.GetWorkId() == "" {
		t.Fatalf("authorized gRPC release failed: %v", err)
	}
	current := v1.NewCurrentIntentServiceClient(connect(listeners.CurrentIntent, &machines.authorized))
	read := &v1.GetCurrentIntentRequest{TenantId: tenant, ResourceId: resource}
	if out, err := current.GetCurrentIntent(ctx, read); err != nil || out.GetRevision() != 1 || !bytes.Equal(out.GetIntentJson(), []byte(intent)) {
		t.Fatalf("authorized gRPC read failed: %v", err)
	}
	work := v1.NewWorkServiceClient(connect(listeners.Work, &machines.authorized))
	if out, err := work.GetCommitWork(ctx, &v1.GetCommitWorkRequest{TenantId: tenant, ResourceId: resource, WorkId: committed.GetWorkId()}); err != nil || out.GetRevision() != 1 || out.GetWorkId() != committed.GetWorkId() {
		t.Fatalf("authorized gRPC work lookup failed: %v", err)
	}
	legacyWork := &v1.GetCommitWorkRequest{TenantId: tenant, ResourceId: resource, WorkId: committed.WorkId}
	if out, err := work.GetCommitWorkArtifact(ctx, legacyWork); out != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("the ordinary Work grant authorized artifact access: %v", err)
	}
	listRequest := &v1.ListCommitWorkRequest{TenantId: tenant, ResourceId: resource, PageSize: 1}
	if out, err := work.ListCommitWork(ctx, listRequest); out != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("the ordinary Work grant authorized enumeration: %v", err)
	}
	change.OperationID, change.ExpectedRevision = "machine-grant-2", 1
	change.Read = append(change.Read,
		policy.Grant{Actor: actor, Resource: resource, Operation: controller.WorkArtifactReadOperation},
		policy.Grant{Actor: actor, Resource: resource, Operation: controller.WorkListOperation})
	runServeTestAuthorize(t, ctx, dir, operator, change, 2)
	if out, err := work.GetCommitWorkArtifact(ctx, legacyWork); out != nil || status.Code(err) != codes.NotFound {
		t.Fatalf("authorized legacy Work did not report the absence of a publication: %v", err)
	}
	preview := v1.NewPreviewServiceClient(connect(listeners.Preview, &machines.authorized))
	if out, err := preview.PreviewIntent(ctx, &v1.PreviewIntentRequest{TenantId: tenant, ResourceId: resource, ExpectedRevision: 1, Candidate: []byte(intent)}); err != nil || out.GetBaselineRevision() != 1 ||
		out.GetBaselineDigest() != out.GetCandidateDigest() || out.GetDifference().GetPolicyImpact().GetStatus() != "complete" ||
		out.GetDifference().GetPolicyImpact().GetChanged() != 0 {
		t.Fatalf("authorized gRPC preview failed: %v", err)
	}
	const changedIntent = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-grpc","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"v6-web","order":1,"match":{"sources":["2001:db8:1::/64"],"destinations":["2001:db8:2::/64"],"protocols":[6],"destinationPorts":[{"first":443,"last":443}]},"action":{"kind":"route","egress":"test-primary","alternatives":["test-secondary"]}}]}`
	changed, err := preview.PreviewIntent(ctx, &v1.PreviewIntentRequest{TenantId: tenant, ResourceId: resource, ExpectedRevision: 1, Candidate: []byte(changedIntent)})
	impact := changed.GetDifference().GetPolicyImpact()
	sample := impact.GetFirstChange()
	if err != nil || impact.GetStatus() != "complete" || impact.GetChanged() != 1 || impact.GetIndeterminate() != 0 ||
		sample.GetSource() != "2001:db8:1::" || sample.GetDestination() != "2001:db8:2::" || sample.GetProtocol() != 6 ||
		sample.GetDestinationPort() != 443 || sample.GetBaseline().GetAction().GetKind() != "block" ||
		sample.GetCandidate().GetRuleId() != "v6-web" || sample.GetCandidate().GetAction().GetEgress() != "test-primary" {
		t.Fatalf("gRPC did not return a reproducible IPv6 behavior change: %v", err)
	}
	if out, err := current.GetCurrentIntent(ctx, read); err != nil || out.GetRevision() != 1 || !bytes.Equal(out.GetIntentJson(), []byte(intent)) {
		t.Fatalf("gRPC preview unexpectedly changed the authoritative intent: %v", err)
	}
	t.Log("official mTLS preview reported exact IPv6 TCP/443 action change, and the committed baseline remained unchanged")
	t.Log("the four shipped gRPC listeners honored exact grants and round-tripped real intent, preview and commit work")

	registerServeCompilation(t, ctx, dir, config, tenant, 1)
	compiled, err := preview.PreviewIntent(ctx, &v1.PreviewIntentRequest{TenantId: tenant, ResourceId: resource,
		ExpectedRevision: 1, Candidate: []byte(intent)})
	if err != nil || len(compiled.GetPlanHash()) != 64 {
		t.Fatalf("mTLS preview did not compile the registered scope: %v", err)
	}
	published, err := release.SubmitIntent(ctx, &v1.SubmitIntentRequest{
		TenantId: tenant, ResourceId: resource, RequestId: "machine-publish", IdempotencyKey: "machine-publish",
		Precondition: &v1.SubmitIntentRequest_ExpectedRevision{ExpectedRevision: 1},
		IntentJson:   []byte(intent), PlanHash: compiled.PlanHash,
	})
	if err != nil || published.GetRevision() != 2 {
		t.Fatalf("mTLS publication failed: %v", err)
	}
	if out, err := work.GetCommitWork(ctx, &v1.GetCommitWorkRequest{TenantId: tenant, ResourceId: resource, WorkId: published.WorkId}); err != nil ||
		out.GetPlanHash() != compiled.PlanHash || len(out.GetArtifactDigest()) != 64 {
		t.Fatalf("mTLS Work did not verify the compiled artifact: %v", err)
	}
	artifactRequest := &v1.GetCommitWorkRequest{TenantId: tenant, ResourceId: resource, WorkId: published.WorkId}
	artifact, err := work.GetCommitWorkArtifact(ctx, artifactRequest)
	if err != nil || artifact.GetTenantId() != tenant || artifact.GetResourceId() != resource || artifact.GetWorkId() != published.WorkId ||
		artifact.GetRevision() != 2 || artifact.GetPlanHash() != compiled.PlanHash || len(artifact.GetArtifact()) == 0 ||
		serveTestDigest(artifact.GetArtifact()) != artifact.GetArtifactDigest() {
		t.Fatalf("mTLS did not return a bound artifact: %v", err)
	}
	t.Log("official mTLS RPCs previewed, atomically published and verified a compiled all-block plan")
	page, err := work.ListCommitWork(ctx, listRequest)
	if err != nil || page.GetTenantId() != tenant || page.GetResourceId() != resource ||
		len(page.GetItems()) != 1 || page.GetItems()[0].GetWorkId() != published.WorkId ||
		page.GetItems()[0].GetPlanHash() != compiled.PlanHash || page.GetNextBeforeRevision() != 2 {
		t.Fatalf("mTLS did not enumerate the compiled Work: %v", err)
	}
	listRequest.BeforeRevision = page.NextBeforeRevision
	page, err = work.ListCommitWork(ctx, listRequest)
	if err != nil || len(page.GetItems()) != 1 || page.GetItems()[0].GetWorkId() != committed.WorkId ||
		page.GetItems()[0].GetRevision() != 1 || page.GetNextBeforeRevision() != 0 {
		t.Fatalf("mTLS page boundary did not return the original Work: %v", err)
	}
	listWire, err := proto.Marshal(&v1.ListCommitWorkRequest{TenantId: tenant, ResourceId: resource, BeforeRevision: listRequest.BeforeRevision})
	if err != nil {
		t.Fatal(err)
	}
	wrapped := protowire.AppendVarint(protowire.AppendTag(listWire, 4, protowire.VarintType), 1<<32)
	if out, err := work.ListCommitWork(ctx, listRequest, grpc.ForceCodec(testWire{request: wrapped})); out != nil || status.Code(err) != codes.Internal {
		t.Fatalf("invalid page-size wire reached the enumerator: %v", err)
	}

	foreign := newServeTestMachineCertificates(t)
	for _, test := range []struct {
		name        string
		certificate *tls.Certificate
		want        codes.Code
	}{
		{"no certificate", nil, codes.Unavailable},
		{"expired trusted certificate", &machines.expired, codes.Unavailable},
		{"wrong issuer", &foreign.authorized, codes.Unavailable},
		{"trusted certificate without grant", &machines.unassigned, codes.PermissionDenied},
	} {
		client := v1.NewCurrentIntentServiceClient(connect(listeners.CurrentIntent, test.certificate))
		if out, err := client.GetCurrentIntent(ctx, read); out != nil || status.Code(err) != test.want {
			t.Errorf("%s returned %v", test.name, err)
		}
		download := v1.NewWorkServiceClient(connect(listeners.Work, test.certificate))
		if out, err := download.GetCommitWorkArtifact(ctx, artifactRequest); out != nil || status.Code(err) != test.want {
			t.Errorf("%s download returned %v", test.name, err)
		}
	}
	if out, err := current.GetCurrentIntent(ctx, &v1.GetCurrentIntentRequest{TenantId: "tenant-b", ResourceId: resource}); out != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant certificate request returned %v", err)
	}
	change.OperationID, change.ExpectedRevision = "machine-grant-3", 2
	change.Commit, change.Read = []commitpolicy.Grant{}, []policy.Grant{}
	runServeTestAuthorize(t, ctx, dir, operator, change, 3)
	if out, err := current.GetCurrentIntent(ctx, read); out != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revocation on an established gRPC channel returned %v", err)
	}
	if out, err := release.SubmitIntent(ctx, request); out != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("idempotent gRPC release after revocation returned %v", err)
	}
	if out, err := work.GetCommitWorkArtifact(ctx, artifactRequest); out != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revocation did not close artifact reads on the established gRPC channel: %v", err)
	}
	if out, err := work.ListCommitWork(ctx, listRequest); out != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revocation did not close Work enumeration on the established gRPC channel: %v", err)
	}
	t.Log("official mTLS Work pages required separate grants, rejected malformed requests and observed revocation on an established channel")
	t.Log("official mTLS download required an independent grant; known artifact bytes matched the digest, and revocation closed the established channel")
	t.Log("missing, expired and wrong-CA certificates were rejected, and grant revocation closed established channels and replay")
}

type testWire struct{ request []byte }

func (testWire) Name() string                       { return "proto" }
func (w testWire) Marshal(any) ([]byte, error)      { return w.request, nil }
func (testWire) Unmarshal(data []byte, v any) error { return proto.Unmarshal(data, v.(proto.Message)) }
