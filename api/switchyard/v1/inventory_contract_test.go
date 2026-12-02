package v1

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"
)

// This stub tests generated transport bindings only; it is not an inventory
// implementation and does not exercise tenant authorization.
type inventoryBindingStub struct {
	UnimplementedInventoryServiceServer
	request *GetIngressSubjectRequest
}

type inventoryGRPCStub struct {
	UnimplementedInventoryServiceServer
}

func (s *inventoryBindingStub) ConfirmInterfaceIdentity(_ context.Context, req *ConfirmInterfaceIdentityRequest) (*ConfirmInterfaceIdentityResponse, error) {
	return &ConfirmInterfaceIdentityResponse{}, nil
}

func (s *inventoryBindingStub) ListInventory(_ context.Context, req *ListInventoryRequest) (*ListInventoryResponse, error) {
	return &ListInventoryResponse{Complete: true}, nil
}

func (s *inventoryBindingStub) GetInventoryObservation(_ context.Context, req *GetInventoryObservationRequest) (*GetInventoryObservationResponse, error) {
	return &GetInventoryObservationResponse{Freshness: InventoryFreshness_INVENTORY_FRESHNESS_UNKNOWN}, nil
}

func (inventoryGRPCStub) GetIngressSubject(_ context.Context, req *GetIngressSubjectRequest) (*GetIngressSubjectResponse, error) {
	return &GetIngressSubjectResponse{Subject: &IngressSubject{TenantId: req.TenantId, SubjectId: req.SubjectId}}, nil
}

func TestGeneratedGRPCClient(t *testing.T) {
	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	RegisterInventoryServiceServer(server, inventoryGRPCStub{})
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	connection, err := grpc.NewClient("passthrough:///inventory", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
		return listener.Dial()
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	response, err := NewInventoryServiceClient(connection).GetIngressSubject(context.Background(), &GetIngressSubjectRequest{TenantId: "tenant", SubjectId: "subject"})
	if err != nil || response.GetSubject().GetTenantId() != "tenant" || response.GetSubject().GetSubjectId() != "subject" {
		t.Fatalf("generated gRPC client: %#v, %v", response, err)
	}
}

func (s *inventoryBindingStub) GetIngressSubject(_ context.Context, req *GetIngressSubjectRequest) (*GetIngressSubjectResponse, error) {
	s.request = req
	return &GetIngressSubjectResponse{Subject: &IngressSubject{
		TenantId: req.TenantId, NodeId: "node", IngressPointId: "point", SubjectId: req.SubjectId,
		ManagementState: ManagementState_MANAGEMENT_STATE_UNMANAGED,
	}}, nil
}

func TestGeneratedHTTPBinding(t *testing.T) {
	server := khttp.NewServer()
	stub := &inventoryBindingStub{}
	RegisterInventoryServiceHTTPServer(server, stub)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/ingress-subject?tenantId=tenant-a&subjectId=subject-a", nil))
	if recorder.Code != http.StatusOK || stub.request == nil || stub.request.TenantId != "tenant-a" || stub.request.SubjectId != "subject-a" {
		t.Fatalf("HTTP binding: status %d request %#v body %s", recorder.Code, stub.request, recorder.Body.String())
	}
	var body struct {
		Subject struct {
			ManagementState string `json:"managementState"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || body.Subject.ManagementState != "MANAGEMENT_STATE_UNMANAGED" {
		t.Fatalf("HTTP JSON enum: %#v, %v", body, err)
	}
}

func TestGeneratedHTTPClient(t *testing.T) {
	server := khttp.NewServer()
	stub := &inventoryBindingStub{}
	RegisterInventoryServiceHTTPServer(server, stub)
	var requestedPath string
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		server.ServeHTTP(w, r)
	}))
	defer host.Close()
	transport, err := khttp.NewClient(context.Background(), khttp.WithEndpoint(host.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	client := NewInventoryServiceHTTPClient(transport)
	got, err := client.GetIngressSubject(context.Background(), &GetIngressSubjectRequest{TenantId: "tenant/a?x", SubjectId: "subject/#"})
	if err != nil || got.GetSubject().GetTenantId() != "tenant/a?x" || got.GetSubject().GetSubjectId() != "subject/#" {
		t.Fatalf("generated client: %#v, %v; path %q", got, err, requestedPath)
	}
}

func TestOpenAPIUsesProtobufJSONEnumNames(t *testing.T) {
	data, err := os.ReadFile("../../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]struct {
			Get struct {
				Parameters []struct {
					Name     string `yaml:"name"`
					Required bool   `yaml:"required"`
					Schema   struct {
						MinLength int `yaml:"minLength"`
					} `yaml:"schema"`
				} `yaml:"parameters"`
			} `yaml:"get"`
		} `yaml:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Type string   `yaml:"type"`
					Enum []string `yaml:"enum"`
				} `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	property := doc.Components.Schemas["switchyard.v1.IngressSubject"].Properties["managementState"]
	want := []string{"MANAGEMENT_STATE_UNSPECIFIED", "MANAGEMENT_STATE_UNMANAGED", "MANAGEMENT_STATE_MANAGED"}
	if property.Type != "string" || !reflect.DeepEqual(property.Enum, want) {
		t.Fatalf("OpenAPI enum does not match JSON: %#v", property)
	}
	params := doc.Paths["/v1/ingress-subject"].Get.Parameters
	if len(params) != 2 || params[0].Name != "tenantId" || !params[0].Required || params[0].Schema.MinLength != 1 || params[1].Name != "subjectId" || !params[1].Required || params[1].Schema.MinLength != 1 {
		t.Fatalf("OpenAPI must require nonempty query parameters: %#v", params)
	}
}

func TestAliasPresenceSurvivesProtoRoundTrip(t *testing.T) {
	empty := ""
	for _, input := range []*IngressSubject{{}, {Alias: &empty}} {
		data, err := proto.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		var decoded IngressSubject
		if err := proto.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if (input.Alias == nil) != (decoded.Alias == nil) {
			t.Fatalf("alias presence lost: %#v -> %#v", input, &decoded)
		}
	}
}
