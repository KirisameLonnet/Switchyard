//go:build switchyard_isolated_test

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func nativeConfirmationAPIRequest(proof domain.SignedInventoryObservation, id string) *v1.ConfirmInterfaceIdentityRequest {
	o := proof.Observation
	kind := v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK
	if o.Source.Kind == domain.InventoryOpenWrtNetifd {
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD
	}
	if o.Source.Kind == domain.InventoryOPNsenseConfigd {
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD
	}
	raw, _ := json.Marshal(proof)
	return &v1.ConfirmInterfaceIdentityRequest{TenantId: o.Scope.TenantID, NodeId: o.Scope.NodeID, NamespaceId: o.Scope.NamespaceID, IngressPointId: o.Scope.IngressPointID, SourceKind: kind, SourceKey: o.Source.NativeKey, InterfaceId: id, OperationId: "browser-native-confirmation", ExpectedRevision: 1, ObservationSha256: serveTestDigest(raw)}
}

func confirmInventoryHTTP(t *testing.T, ctx context.Context, client *http.Client, request *v1.ConfirmInterfaceIdentityRequest, want int, origin bool) *v1.InventoryInterfaceConfirmation {
	t.Helper()
	body, err := protojson.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	code, raw := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/inventory/interface:confirm", body, origin)
	if code != want {
		t.Fatalf("confirmation status %d want %d: %s", code, want, raw)
	}
	if code != 200 {
		return nil
	}
	var response v1.ConfirmInterfaceIdentityResponse
	if protojson.Unmarshal(raw, &response) != nil || response.Confirmation == nil {
		t.Fatalf("confirmation response: %s", raw)
	}
	return response.Confirmation
}

func inventoryConfirmationMachineClient(t *testing.T, address string, serverPEM []byte, certificate tls.Certificate) v1.InventoryServiceClient {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverPEM)
	connection, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{certificate}})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return v1.NewInventoryServiceClient(connection)
}

func assertGrantedNativeConfirmationAPI(t *testing.T, ctx context.Context, first, second *http.Client, request *v1.ConfirmInterfaceIdentityRequest, actor string, serverPEM []byte, machines serveTestMachineCertificates) *v1.ConfirmInterfaceIdentityRequest {
	t.Helper()
	confirmInventoryHTTP(t, ctx, first, request, 403, false)
	firstRecord := confirmInventoryHTTP(t, ctx, first, request, 200, true)
	if firstRecord.ActorId != actor || firstRecord.Revision != 2 || firstRecord.ObservationSha256 != request.ObservationSha256 {
		t.Fatal("browser confirmation lost authenticated actor or observation")
	}
	if secondRecord := confirmInventoryHTTP(t, ctx, second, request, 200, true); !proto.Equal(firstRecord, secondRecord) {
		t.Fatal("HTTP retry changed original confirmation")
	}
	foreign := proto.Clone(request).(*v1.ConfirmInterfaceIdentityRequest)
	foreign.NodeId = "foreign-node"
	confirmInventoryHTTP(t, ctx, first, foreign, 403, true)
	foreign = proto.Clone(request).(*v1.ConfirmInterfaceIdentityRequest)
	foreign.TenantId = "tenant-b"
	confirmInventoryHTTP(t, ctx, first, foreign, 403, true)
	conflict := proto.Clone(request).(*v1.ConfirmInterfaceIdentityRequest)
	conflict.OperationId = "old-confirmation-baseline"
	conflict.ExpectedRevision = 0
	confirmInventoryHTTP(t, ctx, second, conflict, 409, true)
	machineRequest := proto.Clone(request).(*v1.ConfirmInterfaceIdentityRequest)
	machineRequest.OperationId = "machine-native-confirmation"
	machineRequest.ExpectedRevision = 2
	firstMachine := inventoryConfirmationMachineClient(t, inventoryFirstGRPC, serverPEM, machines.authorized)
	response, err := firstMachine.ConfirmInterfaceIdentity(ctx, machineRequest)
	if err != nil || response.GetConfirmation().GetActorId() != "mtls:v1:"+serveTestDigest(machines.authorized.Certificate[0]) || response.GetConfirmation().GetRevision() != 3 {
		t.Fatalf("mTLS confirmation: %+v %v", response, err)
	}
	peer := inventoryConfirmationMachineClient(t, inventorySecondGRPC, serverPEM, machines.authorized)
	if retry, err := peer.ConfirmInterfaceIdentity(ctx, machineRequest); err != nil || !proto.Equal(response, retry) {
		t.Fatalf("mTLS confirmation retry: %+v %v", retry, err)
	}
	unauthorized := inventoryConfirmationMachineClient(t, inventoryFirstGRPC, serverPEM, machines.unassigned)
	if _, err := unauthorized.ConfirmInterfaceIdentity(ctx, machineRequest); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ungranted certificate confirmed an interface: %v", err)
	}
	return machineRequest
}
