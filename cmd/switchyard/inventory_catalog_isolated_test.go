//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func inventoryCatalogTestQueries() []domain.InventoryCatalogQuery {
	return []domain.InventoryCatalogQuery{{TenantID: inventoryNativeScope.TenantID, Kind: domain.InventoryCatalogNodes}, {TenantID: inventoryNativeScope.TenantID, Kind: domain.InventoryCatalogInterfaces, NodeID: inventoryNativeScope.NodeID}, {TenantID: inventoryNativeScope.TenantID, Kind: domain.InventoryCatalogSubjects, NodeID: inventoryNativeScope.NodeID}, {TenantID: inventoryNativeScope.TenantID, Kind: domain.InventoryCatalogEgresses, ResourceID: "catalog"}}
}

func inventoryCatalogTestRequest(kind domain.InventoryCatalogKind) *v1.ListInventoryRequest {
	request := &v1.ListInventoryRequest{TenantId: inventoryNativeScope.TenantID, PageSize: 1}
	switch kind {
	case domain.InventoryCatalogNodes:
		request.Kind = v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_NODES
	case domain.InventoryCatalogInterfaces:
		request.Kind = v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_INTERFACES
		request.NodeId = inventoryNativeScope.NodeID
	case domain.InventoryCatalogSubjects:
		request.Kind = v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_SUBJECTS
		request.NodeId = inventoryNativeScope.NodeID
	case domain.InventoryCatalogEgresses:
		request.Kind = v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_EGRESSES
		request.ResourceId = "catalog"
	}
	return request
}

func readInventoryCatalogHTTP(t *testing.T, ctx context.Context, client *http.Client, request *v1.ListInventoryRequest, want int) *v1.ListInventoryResponse {
	t.Helper()
	q := url.Values{"tenantId": {request.TenantId}, "kind": {request.Kind.String()}, "pageSize": {strconv.FormatUint(uint64(request.PageSize), 10)}}
	for key, value := range map[string]string{"nodeId": request.NodeId, "namespaceId": request.NamespaceId, "ingressPointId": request.IngressPointId, "resourceId": request.ResourceId, "pageToken": request.PageToken} {
		if value != "" {
			q.Set(key, value)
		}
	}
	code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/inventory?"+q.Encode(), nil, false)
	if code != want {
		t.Fatalf("catalogue %s status %d want %d: %s", request.Kind.String(), code, want, body)
	}
	if code != 200 {
		return nil
	}
	var response v1.ListInventoryResponse
	if err := protojson.Unmarshal(body, &response); err != nil {
		t.Fatal(err)
	}
	return &response
}

func registerInventoryCatalogTestInputs(t *testing.T, ctx context.Context, dir string, config serveConfig) domain.CompilationInputs {
	t.Helper()
	var snapshots []domain.Snapshot
	if err := readAuthorizeInput("/tmp/mixed-inputs.json", &snapshots, 200<<10); err != nil || len(snapshots) != 4 {
		t.Fatalf("missing frozen catalogue model: %v", err)
	}
	inputs := domain.CompilationInputs{TenantID: inventoryNativeScope.TenantID, ResourceID: "catalog", Generation: 1}
	for _, snapshot := range snapshots {
		snapshot.Content = bytes.ReplaceAll(snapshot.Content, []byte(`"tenant"`), []byte(`"tenant-a"`))
		snapshot.Digest = serveTestDigest(snapshot.Content)
		switch snapshot.Kind {
		case domain.SnapshotInventory:
			inputs.Inventory = snapshot
		case domain.SnapshotCapabilities:
			inputs.Capabilities = snapshot
		case domain.SnapshotSources:
			inputs.Sources = snapshot
		}
	}
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	return inputs
}

func assertNativeInventoryCatalog(t *testing.T, ctx context.Context, first, second *http.Client, proofs map[string]domain.SignedInventoryObservation, currentBoot string) string {
	t.Helper()
	token := ""
	for _, client := range []*http.Client{first, second} {
		request := inventoryCatalogTestRequest(domain.InventoryCatalogInterfaces)
		seen := map[string]bool{}
		hash := ""
		for {
			page := readInventoryCatalogHTTP(t, ctx, client, request, 200)
			if !page.Complete || page.SnapshotHash == "" || hash != "" && hash != page.SnapshotHash {
				t.Fatal("incomplete or mixed catalogue page")
			}
			hash = page.SnapshotHash
			if token == "" {
				token = page.NextPageToken
			}
			for _, item := range page.Items {
				row := item.GetObservedInterface()
				if row == nil || row.Observation == nil || row.Interface == nil || seen[item.Id] {
					t.Fatal("invalid catalogue row")
				}
				seen[item.Id] = true
				proof, found := proofs[row.Observation.IngressPointId]
				wantFreshness := v1.InventoryFreshness_INVENTORY_FRESHNESS_FRESH
				if proof.Observation.BootID != currentBoot {
					wantFreshness = v1.InventoryFreshness_INVENTORY_FRESHNESS_STALE
				}
				if !found || row.Observation.NamespaceId != inventoryNativeScope.NamespaceID || row.Observation.Visibility != v1.InventoryVisibility_INVENTORY_VISIBILITY_UNKNOWN || row.Observation.SnapshotHash != proof.Observation.SnapshotHash || row.Observation.Sequence != proof.Observation.Sequence || row.Observation.ObservedAt != proof.Observation.ObservedAt || row.Observation.NativeVersion != proof.Observation.Snapshot.NativeVersion || row.Freshness != wantFreshness {
					t.Fatal("catalogue lost original scoped native proof")
				}
				matched := false
				for _, native := range proof.Observation.Snapshot.Interfaces {
					if native.InterfaceID != row.Interface.InterfaceId {
						continue
					}
					matched = true
					if native.NativeName != row.Interface.NativeName || native.NativeConfigID != row.Interface.NativeConfigId || native.NativeDescription != row.Interface.NativeDescription || native.MTU != row.Interface.Mtu || !slices.Equal(native.AddressFamilies, row.Interface.AddressFamilies) || row.Interface.Link.String() != "INVENTORY_LINK_STATE_"+strings.ToUpper(string(native.Link)) || row.Interface.Identity != v1.InventoryInterfaceIdentity_INVENTORY_INTERFACE_IDENTITY_UNCERTAIN || row.Interface.ManagementState != v1.ManagementState_MANAGEMENT_STATE_UNMANAGED {
						t.Fatal("catalogue changed native metadata or identity")
					}
				}
				if !matched {
					t.Fatal("catalogue fabricated an interface")
				}
			}
			if page.NextPageToken == "" {
				break
			}
			request.PageToken = page.NextPageToken
		}
		want := 0
		for _, proof := range proofs {
			want += len(proof.Observation.Snapshot.Interfaces)
		}
		if len(seen) != want {
			t.Fatalf("catalogue merged or lost point-scoped rows: %d want %d", len(seen), want)
		}
	}
	return token
}

func assertInventoryCatalogTransports(t *testing.T, ctx context.Context, httpClient *http.Client, grpcClient v1.InventoryServiceClient) {
	t.Helper()
	for _, query := range inventoryCatalogTestQueries() {
		request := inventoryCatalogTestRequest(query.Kind)
		first := readInventoryCatalogHTTP(t, ctx, httpClient, request, 200)
		other, err := grpcClient.ListInventory(ctx, request)
		if err != nil || !proto.Equal(first, other) || !other.Complete || len(other.Items) == 0 {
			t.Fatalf("HTTP/gRPC catalogue disagree: %+v %v", other, err)
		}
		switch query.Kind {
		case domain.InventoryCatalogNodes:
			if other.Items[0].GetNode().TenantId != inventoryNativeScope.TenantID {
				t.Fatal("foreign node")
			}
		case domain.InventoryCatalogSubjects:
			if other.NextPageToken == "" {
				t.Fatal("point roles merged")
			}
			next := proto.Clone(request).(*v1.ListInventoryRequest)
			next.PageToken = other.NextPageToken
			second, err := grpcClient.ListInventory(ctx, next)
			if err != nil || len(second.GetItems()) != 1 || second.Items[0].GetSubject().IngressPointId == other.Items[0].GetSubject().IngressPointId {
				t.Fatalf("point roles lost: %+v %v", second, err)
			}
		case domain.InventoryCatalogEgresses:
			candidate := other.Items[0].GetEgress()
			if other.InputGeneration != 1 || other.InputDigest == "" || candidate == nil || !candidate.RequiresIdentityConfirmation || candidate.NativeInterfaceReference == "" {
				t.Fatal("frozen candidate lost source or uncertainty")
			}
		}
		foreign := proto.Clone(request).(*v1.ListInventoryRequest)
		foreign.TenantId = "tenant-b"
		readInventoryCatalogHTTP(t, ctx, httpClient, foreign, 403)
	}
}

func assertInventoryCatalogInputGeneration(t *testing.T, ctx context.Context, dir string, config serveConfig, first, second *http.Client, inputs domain.CompilationInputs) {
	t.Helper()
	request := inventoryCatalogTestRequest(domain.InventoryCatalogEgresses)
	page := readInventoryCatalogHTTP(t, ctx, first, request, 200)
	if page.NextPageToken == "" {
		t.Fatal("missing frozen egress pagination")
	}
	request.PageToken = page.NextPageToken
	inputs.Generation++
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	for _, client := range []*http.Client{first, second} {
		readInventoryCatalogHTTP(t, ctx, client, request, 409)
	}
}
