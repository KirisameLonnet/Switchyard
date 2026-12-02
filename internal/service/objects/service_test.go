package objects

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
	"switchyard/internal/compiler"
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
	request controller.CommitRequest
}

func (o *testOperations) GetObjectLibrary(context.Context, controller.ObjectLibraryReadRequest) (controller.ObjectLibraryRecord, error) {
	o.calls++
	return controller.ObjectLibraryRecord{}, controller.ErrIntentNotFound
}
func (o *testOperations) GetObjectLibrarySources(context.Context, controller.CurrentIntentRequest) (domain.ObjectLibrarySourcesRegistration, error) {
	o.calls++
	return domain.ObjectLibrarySourcesRegistration{}, controller.ErrIntentNotFound
}
func (o *testOperations) PreviewObjectLibrary(context.Context, controller.PreviewIntentRequest) (controller.ObjectLibraryPreview, error) {
	o.calls++
	return controller.ObjectLibraryPreview{}, controller.ErrPlanConflict
}
func (o *testOperations) SubmitObjectLibrary(_ context.Context, request controller.CommitRequest) (controller.CommitResult, error) {
	o.calls++
	o.request = request
	return controller.CommitResult{Revision: request.ExpectedRevision + 1, WorkID: "work-1"}, nil
}

func testSubmission() *v1.SubmitObjectLibraryRequest {
	return &v1.SubmitObjectLibraryRequest{TenantId: "tenant", LibraryId: "library", RequestId: "request", IdempotencyKey: "operation", PlanHash: strings.Repeat("a", 64), Precondition: &v1.SubmitObjectLibraryRequest_ExpectedRevision{ExpectedRevision: 1},
		Library: &v1.ObjectLibraryConfig{SchemaVersion: domain.ObjectLibraryIntentVersion, AddressGroups: []*v1.ObjectLibraryAddressGroup{{Id: "group", Members: []*v1.ObjectLibraryAddressMember{{Id: "prefix", Value: &v1.ObjectLibraryAddressMember_Prefix{Prefix: "192.0.2.0/24"}}}}}}}
}

func TestServiceGroupTypedBoundaries(t *testing.T) {
	request := testSubmission()
	request.Library.ServiceGroups = []*v1.ObjectLibraryServiceGroup{{
		Id: "https", Name: "HTTPS", Protocols: []uint32{6, 17},
		DestinationPorts: []*v1.ObjectLibraryServicePort{{First: 443, Last: 443}},
	}}
	raw, err := protojson.Marshal(request)
	if err != nil || !validJSON(raw, &v1.SubmitObjectLibraryRequest{}) {
		t.Fatalf("typed numeric protocol or port rejected by HTTP boundary: %v", err)
	}
	for _, invalid := range []string{`"443"`, `443.0`, `4.43e2`, `4294967296`} {
		if validJSON(bytes.Replace(raw, []byte("443"), []byte(invalid), 1), &v1.SubmitObjectLibraryRequest{}) {
			t.Fatalf("noncanonical or overflowing port admitted: %s", invalid)
		}
	}
	wire, err := proto.Marshal(request)
	var decoded v1.SubmitObjectLibraryRequest
	if err != nil || DecodeGRPCRequest(wire, &decoded) != nil || !proto.Equal(request, &decoded) {
		t.Fatalf("packed protocol list rejected by gRPC boundary: %v", err)
	}
}

func TestObjectLibraryWireRejectsCompetingNestedValues(t *testing.T) {
	request := testSubmission()
	raw, _ := proto.Marshal(request)
	if err := DecodeGRPCRequest(raw, &v1.SubmitObjectLibraryRequest{}); err != nil {
		t.Fatal(err)
	}
	duplicate := protowire.AppendTag(bytes.Clone(raw), 1, protowire.BytesType)
	duplicate = protowire.AppendString(duplicate, "other-tenant")
	member, _ := proto.Marshal(request.Library.AddressGroups[0].Members[0])
	member = protowire.AppendTag(member, 3, protowire.BytesType)
	member = protowire.AppendString(member, "another-group")
	group := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "group")
	group = protowire.AppendBytes(protowire.AppendTag(group, 2, protowire.BytesType), member)
	config := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), domain.ObjectLibraryIntentVersion)
	config = protowire.AppendBytes(protowire.AppendTag(config, 2, protowire.BytesType), group)
	base := proto.Clone(request).(*v1.SubmitObjectLibraryRequest)
	base.Library = nil
	outer, _ := proto.Marshal(base)
	outer = protowire.AppendBytes(protowire.AppendTag(outer, 7, protowire.BytesType), config)
	for _, body := range [][]byte{duplicate, outer} {
		if err := DecodeGRPCRequest(body, &v1.SubmitObjectLibraryRequest{}); err == nil {
			t.Fatal("ambiguous scope or nested member survived original-wire admission")
		}
	}
	if err := DecodeGRPCRequest(raw, (*v1.SubmitObjectLibraryRequest)(nil)); err == nil {
		t.Fatal("nil decoder target was accepted")
	}
}

func TestObjectLibraryHTTPBindsActorAndRejectsAmbiguousScope(t *testing.T) {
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
	call := func(body []byte, fromOrigin bool) int {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, origin+"/v1/object-library:submit", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		if fromOrigin {
			request.Header.Set("Origin", origin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("object response was cacheable")
		}
		return response.StatusCode
	}
	body, _ := protojson.Marshal(testSubmission())
	if code := call(body, false); code != 403 || ops.calls != 0 {
		t.Fatalf("origin boundary: %d calls=%d", code, ops.calls)
	}
	if code := call(body, true); code != 200 || ops.request.ActorID != "session-principal" || ops.request.ResourceID != domain.ObjectLibraryResourceID("tenant", "library") {
		t.Fatalf("authenticated scope: %d %+v", code, ops.request)
	}
	if library, err := compiler.ParseObjectLibraryIntent("tenant", ops.request.Content); err != nil || library.LibraryID != "library" {
		t.Fatalf("canonical scoped candidate: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(string(body), `"tenantId":"tenant"`, `"tenantId":"tenant","tenantId":"other"`, 1),
		strings.Replace(string(body), `"prefix":"192.0.2.0/24"`, `"prefix":"192.0.2.0/24","groupId":"group"`, 1),
		strings.Replace(string(body), `"schemaVersion"`, `"schema_version"`, 1),
		strings.Replace(string(body), `"schemaVersion":"switchyard.object-library.v1"`, `"schemaVersion":"switchyard.object-library.v1","tenantId":"other"`, 1),
		strings.Replace(string(body), `"expectedRevision":"1"`, `"expectedRevision":1`, 1),
		strings.Replace(string(body), `"expectedRevision":"1"`, `"expectedRevision":"01"`, 1),
		strings.Replace(string(body), `"requestId":"request"`, `"requestId":"\ud800"`, 1),
		strings.TrimSuffix(string(body), "}") + `,"actorId":"forged"}`,
	} {
		before := ops.calls
		if code := call([]byte(bad), true); code != 400 || ops.calls != before {
			t.Fatalf("malformed body reached operations: %d %s", code, bad)
		}
	}
}
