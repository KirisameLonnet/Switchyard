//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os/exec"
	"path/filepath"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const inventoryServeMode = "serve-inventory"
const inventoryFirstGRPC = "127.0.0.1:8557"
const inventorySecondGRPC = "127.0.0.1:8558"

func serveTestIngressSubjects(t *testing.T, ctx context.Context, dir, operator string, config serveConfig,
	intent *clientv3.Client, first, second *http.Client, serverPEM []byte, machines serveTestMachineCertificates, initial map[string]grantadmin.Change, actor string) {
	t.Helper()
	const tenantA, tenantB = "tenant-a", "tenant-b"
	alias, emptyAlias := "接口 A", ""
	a := etcd.IngressSubjectRegistration{TenantID: tenantA, NodeID: "local-node", IngressPointID: "ingress-vlan.58", SubjectID: "subject-local-1", Alias: &alias}
	b := etcd.IngressSubjectRegistration{TenantID: tenantB, NodeID: "local-node", IngressPointID: "other-ingress", SubjectID: a.SubjectID, Alias: &emptyAlias}
	other := etcd.IngressSubjectRegistration{TenantID: tenantA, NodeID: "local-node", IngressPointID: b.IngressPointID, SubjectID: "subject-local-2"}
	candidate := func(label string, subject etcd.IngressSubjectRegistration) string {
		path := filepath.Join(dir, "subject-"+label+".json")
		writeServeTestJSON(t, path, subject)
		return path
	}
	provisioner := filepath.Join(dir, "inventory-provisioner.json")
	writeServeTestJSON(t, provisioner, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	register := func(file string) ([]byte, error) {
		return exec.CommandContext(ctx, "/tmp/switchyard", "register-ingress-subject", "--config", provisioner, "--subject", file).CombinedOutput()
	}
	mustRegister := func(file string) {
		t.Helper()
		if out, err := register(file); err != nil {
			t.Fatalf("product subject provisioning failed: %v: %s", err, out)
		}
	}
	aPath := candidate("a", a)
	mustRegister(aPath)
	mustRegister(aPath)
	mustRegister(candidate("b", b))
	mustRegister(candidate("other", other))
	unrelated := other
	unrelated.SubjectID = "policy"
	mustRegister(candidate("requires-inventory-grant", unrelated))
	moved := a
	moved.IngressPointID = other.IngressPointID
	if out, err := register(candidate("reuse", moved)); err == nil || !bytes.Contains(out, []byte(etcd.ErrIngressSubjectConflict.Error())) {
		t.Fatalf("existing subject was moved to a different point: %v: %s", err, out)
	}
	verifyConcurrentIngressRegistration(t, a, candidate, register)

	const missing = "reserved-permission-but-missing"
	machine := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
	changeA := initial[tenantA]
	changeA.OperationID, changeA.ExpectedRevision = "inventory-grants-a", 1
	changeA.Read = append(changeA.Read,
		policy.Grant{Actor: actor, Resource: a.SubjectID, Operation: policy.OperationInventoryRead},
		policy.Grant{Actor: actor, Resource: other.SubjectID, Operation: policy.OperationInventoryRead},
		policy.Grant{Actor: actor, Resource: missing, Operation: policy.OperationInventoryRead},
		policy.Grant{Actor: machine, Resource: a.SubjectID, Operation: policy.OperationInventoryRead})
	runServeTestAuthorize(t, ctx, dir, operator, changeA, 2)
	changeB := initial[tenantB]
	changeB.OperationID, changeB.ExpectedRevision = "inventory-grants-b", 1
	changeB.Read = []policy.Grant{{Actor: machine, Resource: b.SubjectID, Operation: policy.OperationInventoryRead}}
	runServeTestAuthorize(t, ctx, dir, operator, changeB, 2)

	checkHTTP := func(client *http.Client, tenant, subject string, want int) *v1.IngressSubject {
		t.Helper()
		path := "/v1/ingress-subject?tenantId=" + url.QueryEscape(tenant) + "&subjectId=" + url.QueryEscape(subject)
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, serveTestOrigin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("subject read for %s/%s returned %d or enabled caching", tenant, subject, response.StatusCode)
		}
		if response.StatusCode != http.StatusOK {
			if bytes.Contains(raw, []byte("ingress-vlan")) || bytes.Contains(raw, []byte(alias)) {
				t.Fatal("rejected subject read exposed data")
			}
			return nil
		}
		var payload v1.GetIngressSubjectResponse
		if err := protojson.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		return payload.GetSubject()
	}
	checkSubject := func(got *v1.IngressSubject, want etcd.IngressSubjectRegistration) {
		t.Helper()
		if got == nil || got.GetTenantId() != want.TenantID || got.GetNodeId() != want.NodeID ||
			got.GetIngressPointId() != want.IngressPointID || got.GetSubjectId() != want.SubjectID ||
			got.GetManagementState() != v1.ManagementState_MANAGEMENT_STATE_UNMANAGED ||
			(got.Alias == nil) != (want.Alias == nil) || want.Alias != nil && got.GetAlias() != *want.Alias {
			t.Fatal("official subject response did not match the exact saved scope and management state")
		}
	}
	anonymous, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	checkHTTP(serveTestClient(t, "127.0.0.1:8443", serverPEM, anonymous), tenantA, a.SubjectID, http.StatusUnauthorized)
	for _, client := range []*http.Client{first, second} {
		checkSubject(checkHTTP(client, tenantA, a.SubjectID, http.StatusOK), a)
		checkSubject(checkHTTP(client, tenantA, other.SubjectID, http.StatusOK), other)
		checkHTTP(client, tenantB, b.SubjectID, http.StatusForbidden)
		checkHTTP(client, tenantA, missing, http.StatusNotFound)
		checkHTTP(client, tenantA, "ungranted-missing", http.StatusForbidden)
		checkHTTP(client, tenantA, unrelated.SubjectID, http.StatusForbidden)
	}
	if code, _ := serveTestRequest(t, ctx, first, http.MethodGet, "/v1/ingress-subject?tenantId=tenant-a&subjectId=a&subjectId=b", nil, false); code != http.StatusBadRequest {
		t.Fatalf("duplicate inventory query returned %d", code)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverPEM) {
		t.Fatal("invalid inventory server root")
	}
	connect := func(address string, cert *tls.Certificate) v1.InventoryServiceClient {
		t.Helper()
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
		tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
		client, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		return v1.NewInventoryServiceClient(client)
	}
	read := &v1.GetIngressSubjectRequest{TenantId: tenantA, SubjectId: a.SubjectID}
	machineClients := []v1.InventoryServiceClient{connect(inventoryFirstGRPC, &machines.authorized), connect(inventorySecondGRPC, &machines.authorized)}
	for _, client := range machineClients {
		for _, entry := range []etcd.IngressSubjectRegistration{a, b} {
			got, err := client.GetIngressSubject(ctx, &v1.GetIngressSubjectRequest{TenantId: entry.TenantID, SubjectId: entry.SubjectID})
			if err != nil {
				t.Fatal(err)
			}
			checkSubject(got.GetSubject(), entry)
		}
	}
	encoded, err := proto.Marshal(read)
	if err != nil {
		t.Fatal(err)
	}
	repeated := protowire.AppendString(protowire.AppendTag(encoded, 1, protowire.BytesType), tenantB)
	if got, err := machineClients[0].GetIngressSubject(ctx, read, grpc.ForceCodec(testWire{request: repeated})); got != nil || status.Code(err) != codes.Internal {
		t.Fatalf("ambiguous inventory protobuf reached the product handler: %v", err)
	}
	if got, err := machineClients[0].GetIngressSubject(ctx, &v1.GetIngressSubjectRequest{TenantId: tenantA}); got != nil || status.Code(err) != codes.InvalidArgument {
		t.Fatalf("inventory returned an invalid result for an empty subject ID: %v", err)
	}
	if got, err := connect(inventorySecondGRPC, &machines.expired).GetIngressSubject(ctx, read); got != nil || status.Code(err) != codes.Unavailable {
		t.Fatalf("inventory accepted expired mTLS certificate: %v", err)
	}
	if got, err := connect(inventorySecondGRPC, &machines.unassigned).GetIngressSubject(ctx, read); got != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("inventory accepted mTLS identity without a subject grant: %v", err)
	}
	t.Log("both official inventory replicas returned exact scoped subjects over Kratos HTTPS and mTLS gRPC, including distinct records with the same subject ID across tenants")

	registration := config.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(tenantA)) +
		"/inventory/ingress-subjects/" + base64.RawURLEncoding.EncodeToString([]byte(other.SubjectID)) + "/registration"
	if _, err := intent.Delete(ctx, registration); err != nil {
		t.Fatal(err)
	}
	checkHTTP(first, tenantA, other.SubjectID, http.StatusServiceUnavailable)
	if out, err := register(candidate("restore-deleted", other)); err == nil || !bytes.Contains(out, []byte(etcd.ErrIngressSubjectConflict.Error())) {
		t.Fatalf("subject ID was reused after losing its registration: %v: %s", err, out)
	}
	verifyInventoryAuthorizationWithdrawal(t, ctx, dir, operator, config, a, actor, initial[tenantA])
	for i, client := range []*http.Client{first, second} {
		checkHTTP(client, tenantA, a.SubjectID, http.StatusForbidden)
		if got, err := machineClients[i].GetIngressSubject(ctx, read); got != nil || status.Code(err) != codes.PermissionDenied {
			t.Fatalf("live TLS connection retained withdrawn subject grant: %v", err)
		}
	}
	checkHTTP(second, tenantA, other.SubjectID, http.StatusForbidden)
	t.Log("concurrent registration had one winner, an incomplete record could not be reused, and stale authorization could not read a subject")
}

func verifyConcurrentIngressRegistration(t *testing.T, registration etcd.IngressSubjectRegistration,
	candidate func(string, etcd.IngressSubjectRegistration) string, register func(string) ([]byte, error)) {
	t.Helper()
	registration.SubjectID = "concurrent-subject"
	files := []string{candidate("race-a", registration)}
	registration.IngressPointID = "other-concurrent-point"
	files = append(files, candidate("race-b", registration))
	start := make(chan struct{})
	type result struct {
		out []byte
		err error
	}
	results := make(chan result, len(files))
	for _, path := range files {
		go func() {
			<-start
			out, err := register(path)
			results <- result{out, err}
		}()
	}
	close(start)
	var successes int
	for range files {
		result := <-results
		if result.err == nil {
			successes++
		} else if !bytes.Contains(result.out, []byte(etcd.ErrIngressSubjectConflict.Error())) {
			t.Fatalf("unexpected concurrent registration failure: %v: %s", result.err, result.out)
		}
	}
	if successes != 1 {
		t.Fatalf("%d conflicting registrations succeeded", successes)
	}
}

func verifyInventoryAuthorizationWithdrawal(t *testing.T, ctx context.Context, dir, operator string,
	config serveConfig, subject etcd.IngressSubjectRegistration, actor string, initial grantadmin.Change) {
	t.Helper()
	store, closeStore, err := openFencedStore(ctx, config.ETCD, config.Recovery)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()
	authz, err := authorizer.New(store)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := authz.AuthorizeSubjectRead(ctx, actor, subject.TenantID, subject.SubjectID)
	if err != nil {
		t.Fatal(err)
	}
	use := domain.AuthUseRequest{TenantID: subject.TenantID, ActorID: actor, ResourceID: subject.SubjectID, Operation: domain.AuthOperationInventoryRead}
	held, err := controller.AuthorizeFenceUse(allowed.Fence, allowed.Epoch, use, allowed.Decision)
	if err != nil {
		t.Fatal(err)
	}
	initial.OperationID, initial.ExpectedRevision = "withdraw-inventory", 2
	runServeTestAuthorize(t, ctx, dir, operator, initial, 3)
	row, err := store.LookupIngressSubject(ctx, subject.TenantID, subject.SubjectID, actor, held)
	if row != nil || !errors.Is(err, controller.ErrAuthorizationChanged) {
		t.Fatalf("previously allowed inventory read did not observe fence replacement: %v", err)
	}
}
