package egress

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
	return inventory.Principal{ID: "real-principal"}, nil
}

type testOperations struct {
	calls   int
	request controller.CommitRequest
}

func (o *testOperations) GetEgressTarget(context.Context, controller.EgressTargetReadRequest) (controller.EgressTargetRecord, error) {
	o.calls++
	return controller.EgressTargetRecord{}, controller.ErrIntentNotFound
}
func (o *testOperations) PreviewEgressTarget(context.Context, controller.PreviewIntentRequest) (controller.EgressTargetPreview, error) {
	o.calls++
	return controller.EgressTargetPreview{}, controller.ErrPlanConflict
}
func (o *testOperations) SubmitEgressTarget(_ context.Context, r controller.CommitRequest) (controller.CommitResult, error) {
	o.calls++
	o.request = r
	return controller.CommitResult{Revision: r.ExpectedRevision + 1, WorkID: "work-1"}, nil
}

func testSubmission() *v1.SubmitEgressTargetRequest {
	return &v1.SubmitEgressTargetRequest{TenantId: "tenant", EgressId: "opaque-target", RequestId: "request", IdempotencyKey: "operation", PlanHash: strings.Repeat("a", 64), Precondition: &v1.SubmitEgressTargetRequest_ExpectedRevision{ExpectedRevision: 1},
		Target: &v1.EgressTargetConfig{SchemaVersion: domain.EgressTargetIntentVersion, Alias: "display", Input: &v1.EgressTargetInput{ResourceId: "routing", Generation: 1, Digest: strings.Repeat("b", 64)}, Interface: &v1.EgressTargetInterface{NodeId: "node", NamespaceId: "ns", IngressPointId: "point", SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: "native", InterfaceId: "observed"}, ConfirmationRevision: 1, Targets: []*v1.EgressTargetCandidate{{CandidateId: "candidate", LeaseId: "lease", Family: "ipv4"}}}}
}

func TestEgressWireRejectsNestedInputMerge(t *testing.T) {
	r := testSubmission()
	raw, _ := proto.Marshal(r)
	if err := DecodeGRPCRequest(raw, &v1.SubmitEgressTargetRequest{}); err != nil {
		t.Fatal(err)
	}
	duplicate := protowire.AppendString(protowire.AppendTag(bytes.Clone(raw), 1, protowire.BytesType), "other-tenant")
	input, _ := proto.Marshal(r.Target.Input)
	input = protowire.AppendVarint(protowire.AppendTag(input, 2, protowire.VarintType), 2)
	config := proto.Clone(r.Target).(*v1.EgressTargetConfig)
	config.Input = nil
	body, _ := proto.Marshal(config)
	body = protowire.AppendBytes(protowire.AppendTag(body, 3, protowire.BytesType), input)
	base := proto.Clone(r).(*v1.SubmitEgressTargetRequest)
	base.Target = nil
	outer, _ := proto.Marshal(base)
	outer = protowire.AppendBytes(protowire.AppendTag(outer, 7, protowire.BytesType), body)
	for _, bad := range [][]byte{duplicate, outer} {
		if DecodeGRPCRequest(bad, &v1.SubmitEgressTargetRequest{}) == nil {
			t.Fatal("ambiguous tenant or input generation survived original wire")
		}
	}
}

func TestEgressHTTPBindsScopeAndRejectsImplicitNativeFields(t *testing.T) {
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
	call := func(body []byte, own bool) int {
		t.Helper()
		r, err := http.NewRequest(http.MethodPost, origin+"/v1/egress-target:submit", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if own {
			r.Header.Set("Origin", origin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		res, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable target response")
		}
		return res.StatusCode
	}
	body, _ := protojson.Marshal(testSubmission())
	if code := call(body, false); code != 403 || ops.calls != 0 {
		t.Fatalf("origin: %d", code)
	}
	if code := call(body, true); code != 200 || ops.request.ActorID != "real-principal" || ops.request.ResourceID != domain.EgressTargetResourceID("tenant", "opaque-target") {
		t.Fatalf("scope/actor: %d %+v", code, ops.request)
	}
	if parsed, err := compiler.ParseEgressTargetIntent("tenant", ops.request.Content); err != nil || parsed.Interface.Scope.TenantID != "tenant" {
		t.Fatalf("inherited scope: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(string(body), `"tenantId":"tenant"`, `"tenantId":"tenant","tenantId":"other"`, 1),
		strings.Replace(string(body), `"generation":"1"`, `"generation":"1","generation":"2"`, 1),
		strings.Replace(string(body), `"generation":"1"`, `"generation":1`, 1),
		strings.Replace(string(body), `"nodeId":"node"`, `"nodeId":"node","tenantId":"other"`, 1),
		strings.Replace(string(body), `"schemaVersion"`, `"schema_version"`, 1),
		strings.Replace(string(body), `"candidateId":"candidate"`, `"candidateId":"candidate","gateway":"198.51.100.1"`, 1),
		strings.Replace(string(body), `"requestId":"request"`, `"requestId":"\ud800"`, 1),
	} {
		before := ops.calls
		if code := call([]byte(bad), true); code != 400 || ops.calls != before {
			t.Fatalf("invalid target reached operations: %d %s", code, bad)
		}
	}
}
