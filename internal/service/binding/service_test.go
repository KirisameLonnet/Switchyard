package binding

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type testAuth struct{}

func (testAuth) Authenticate(context.Context) (inventory.Principal, error) {
	return inventory.Principal{ID: "session-principal"}, nil
}

type testOperations struct {
	calls   int
	actor   string
	request controller.CommitRequest
}

func (o *testOperations) GetRoleBinding(_ context.Context, r controller.RoleBindingReadRequest) (controller.RoleBindingRecord, error) {
	o.calls++
	o.actor = r.ActorID
	return controller.RoleBindingRecord{ResourceID: domain.RoleBindingResourceID(r.Subject), Binding: domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: r.Subject, Managed: false}}, nil
}
func (o *testOperations) PreviewRoleBinding(_ context.Context, r controller.PreviewIntentRequest) (controller.RoleBindingPreview, error) {
	o.calls++
	o.actor = r.ActorID
	return controller.RoleBindingPreview{}, controller.ErrPlanConflict
}
func (o *testOperations) SubmitRoleBinding(_ context.Context, r controller.CommitRequest) (controller.CommitResult, error) {
	o.calls++
	o.actor = r.ActorID
	o.request = r
	return controller.CommitResult{Revision: r.ExpectedRevision + 1, WorkID: "work-1"}, nil
}

func testSubmission() *v1.SubmitRoleBindingRequest {
	managed := false
	return &v1.SubmitRoleBindingRequest{TenantId: "tenant", NodeId: "node", IngressPointId: "point", SubjectId: "subject", RequestId: "request", IdempotencyKey: "operation", Binding: &v1.RoleBindingConfig{SchemaVersion: domain.RoleBindingIntentVersion, Managed: &managed}, PlanHash: strings.Repeat("a", 64), Precondition: &v1.SubmitRoleBindingRequest_ExpectedRevision{ExpectedRevision: 1}}
}

func TestBindingWireRejectsNestedAliasesDuplicatesAndUnknownEnums(t *testing.T) {
	request := testSubmission()
	raw, err := proto.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := DecodeGRPCRequest(raw, &v1.SubmitRoleBindingRequest{}); err != nil {
		t.Fatal(err)
	}
	duplicate := protowire.AppendTag(bytes.Clone(raw), 1, protowire.BytesType)
	duplicate = protowire.AppendString(duplicate, "other-tenant")
	competing := protowire.AppendTag(bytes.Clone(raw), 7, protowire.VarintType)
	competing = protowire.AppendVarint(competing, 1)
	base := proto.Clone(request).(*v1.SubmitRoleBindingRequest)
	base.Binding = nil
	baseRaw, _ := proto.Marshal(base)
	nested, _ := proto.Marshal(request.Binding)
	duplicateNested := protowire.AppendTag(bytes.Clone(nested), 2, protowire.VarintType)
	duplicateNested = protowire.AppendVarint(duplicateNested, 1)
	badBoolean := protowire.AppendTag(nil, 1, protowire.BytesType)
	badBoolean = protowire.AppendString(badBoolean, domain.RoleBindingIntentVersion)
	badBoolean = protowire.AppendTag(badBoolean, 2, protowire.VarintType)
	badBoolean = protowire.AppendVarint(badBoolean, 2)
	unknownNested := protowire.AppendTag(bytes.Clone(nested), 99, protowire.VarintType)
	unknownNested = protowire.AppendVarint(unknownNested, 1)
	for _, body := range [][]byte{duplicateNested, badBoolean, unknownNested} {
		wrapped := protowire.AppendTag(bytes.Clone(baseRaw), 9, protowire.BytesType)
		wrapped = protowire.AppendBytes(wrapped, body)
		if err := DecodeGRPCRequest(wrapped, &v1.SubmitRoleBindingRequest{}); err == nil {
			t.Fatal("ambiguous nested wire accepted")
		}
	}
	for _, body := range [][]byte{duplicate, competing} {
		if err := DecodeGRPCRequest(body, &v1.SubmitRoleBindingRequest{}); err == nil {
			t.Fatal("ambiguous request wire accepted")
		}
	}
	badEnum := proto.Clone(request).(*v1.SubmitRoleBindingRequest)
	badEnum.Binding.Management = &v1.RoleBindingManagement{Visibility: 99}
	body, _ := proto.Marshal(badEnum)
	if err := DecodeGRPCRequest(body, &v1.SubmitRoleBindingRequest{}); err == nil {
		t.Fatal("unknown enum survived the wire boundary")
	}
}

func TestBindingHTTPUsesAuthenticatedActorAndExplicitUnbind(t *testing.T) {
	ops := &testOperations{}
	service, err := New(testAuth{}, ops)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	handler, err := NewHTTPHandler(origin, service)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	request := testSubmission()
	body, _ := protojson.Marshal(request)
	call := func(method, path string, body []byte, fromOrigin bool) (int, []byte) {
		t.Helper()
		r, err := http.NewRequest(method, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if fromOrigin {
			r.Header.Set("Origin", origin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, _ := io.ReadAll(response.Body)
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("binding response was cacheable")
		}
		return response.StatusCode, raw
	}
	if code, _ := call(http.MethodPost, "/v1/role-binding:submit", body, false); code != 403 || ops.calls != 0 {
		t.Fatalf("origin boundary: %d calls=%d", code, ops.calls)
	}
	if code, raw := call(http.MethodPost, "/v1/role-binding:submit", body, true); code != 200 || ops.actor != "session-principal" || ops.request.ResourceID != domain.RoleBindingResourceID(domain.RoleBindingSubject{TenantID: request.TenantId, NodeID: request.NodeId, IngressPointID: request.IngressPointId, SubjectID: request.SubjectId}) {
		t.Fatalf("submission scope/actor: %d %s", code, raw)
	}
	for _, bad := range []string{
		strings.Replace(string(body), `"tenantId":"tenant"`, `"tenantId":"tenant","tenantId":"other"`, 1),
		strings.Replace(string(body), `"managed":false`, `"managed":false,"managed":true`, 1),
		strings.Replace(string(body), `"managed":false`, `"managed":null`, 1),
		strings.Replace(string(body), `"schemaVersion"`, `"schema_version"`, 1),
		strings.Replace(string(body), `"expectedRevision":"1"`, `"expectedRevision":1`, 1),
		strings.Replace(string(body), `"expectedRevision":"1"`, `"expectedRevision":"01"`, 1),
		strings.Replace(string(body), `"requestId":"request"`, `"requestId":"\ud800"`, 1),
		strings.TrimSuffix(string(body), "}") + `,"actorId":"forged"}`,
	} {
		before := ops.calls
		if code, _ := call(http.MethodPost, "/v1/role-binding:submit", []byte(bad), true); code != 400 || ops.calls != before {
			t.Fatalf("invalid nested body reached operations: %d %s", code, bad)
		}
	}
	if code, _ := call(http.MethodGet, "/v1/role-binding?tenantId=tenant&nodeId=node&ingressPointId=point&subjectId=subject", nil, false); code != 200 {
		t.Fatalf("registered unbound role read: %d", code)
	}
	if code, _ := call(http.MethodGet, "/v1/role-binding?tenantId=tenant&nodeId=node&ingressPointId=point&subjectId=subject&subjectId=other", nil, false); code != 400 {
		t.Fatalf("duplicate scope query accepted: %d", code)
	}
	request.Binding.Managed = nil
	if _, err := service.submit(context.Background(), request); err == nil {
		t.Fatal("missing managed presence silently unbound")
	}
}
