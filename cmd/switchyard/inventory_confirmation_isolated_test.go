//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os/exec"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func confirmNativeInventoryInterface(t *testing.T, ctx context.Context, dir, operator string, proof domain.SignedInventoryObservation, id string) domain.InventoryInterfaceReference {
	t.Helper()
	ref := domain.InventoryInterfaceReference{Scope: proof.Observation.Scope, Source: proof.Observation.Source, InterfaceID: id}
	raw, _ := json.Marshal(proof)
	request := domain.InventoryConfirmationRequest{Reference: ref, OperationID: "explicit-native-interface", ObservationSHA256: serveTestDigest(raw)}
	input := filepath.Join(dir, "interface-confirmation.json")
	writeServeTestJSON(t, input, request)
	var first []byte
	for range 2 {
		result, err := exec.CommandContext(ctx, "/tmp/switchyard", "confirm-interface-identity", "--config", operator, "--request", input).CombinedOutput()
		if err != nil {
			t.Fatalf("explicit native confirmation: %v %s", err, result)
		}
		var record domain.InventoryInterfaceConfirmation
		if json.Unmarshal(result, &record) != nil || !record.Valid() || record.Reference != ref || record.Revision != 1 || record.ObservationSHA256 != request.ObservationSHA256 || record.BootID != proof.Observation.BootID {
			t.Fatalf("confirmation lost source: %s", result)
		}
		if first != nil && !bytes.Equal(first, result) {
			t.Fatal("operator retry changed durable confirmation")
		}
		first = result
	}
	return ref
}

func inspectNativeInventoryIdentity(t *testing.T, ctx context.Context, dir, operator string, ref domain.InventoryInterfaceReference, want domain.InventoryIdentityState) {
	t.Helper()
	input := filepath.Join(dir, "interface-reference.json")
	writeServeTestJSON(t, input, ref)
	result, err := exec.CommandContext(ctx, "/tmp/switchyard", "inspect-interface-identity", "--config", operator, "--reference", input).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect native identity: %v %s", err, result)
	}
	var view domain.InventoryInterfaceIdentityView
	if json.Unmarshal(result, &view) != nil || view.State != want || view.Confirmation == nil || view.Confirmation.Reference != ref {
		t.Fatalf("current native identity: %s", result)
	}
}

func assertInventoryIdentityPage(t *testing.T, ctx context.Context, first, second *http.Client, ref domain.InventoryInterfaceReference, want v1.InventoryIdentityState, present bool) string {
	t.Helper()
	token := ""
	for _, client := range []*http.Client{first, second} {
		request := inventoryCatalogTestRequest(domain.InventoryCatalogInterfaces)
		found := false
		for {
			page := readInventoryCatalogHTTP(t, ctx, client, request, 200)
			if token == "" {
				token = page.NextPageToken
			}
			for _, item := range page.Items {
				row := item.GetObservedInterface()
				if row.Interface.InterfaceId != ref.InterfaceID || row.Observation.IngressPointId != ref.Scope.IngressPointID {
					continue
				}
				found = true
				if row.IdentityResolution == nil || row.IdentityResolution.State != want || row.Interface.Identity != v1.InventoryInterfaceIdentity_INVENTORY_INTERFACE_IDENTITY_UNCERTAIN || row.Interface.ManagementState != v1.ManagementState_MANAGEMENT_STATE_UNMANAGED {
					t.Fatalf("identity resolution changed raw observation or management: %+v", row)
				}
				if want == v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_CONFIRMED && (row.IdentityResolution.Confirmation == nil || row.IdentityResolution.Confirmation.Revision == 0 || row.IdentityResolution.Confirmation.BootId != row.Observation.BootId || row.IdentityResolution.Confirmation.InterfaceId != ref.InterfaceID) {
					t.Fatal("confirmation lost its provenance")
				}
				if want == v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION && row.IdentityResolution.Confirmation != nil {
					t.Fatal("new reference inherited old confirmation")
				}
			}
			if page.NextPageToken == "" {
				break
			}
			request.PageToken = page.NextPageToken
		}
		if found != present {
			t.Fatalf("current reference presence %v want %v", found, present)
		}
	}
	return token
}

func assertConfirmedIdentityGRPC(t *testing.T, ctx context.Context, serverPEM []byte, certificate tls.Certificate, ref domain.InventoryInterfaceReference) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverPEM)
	for _, address := range []string{inventoryFirstGRPC, inventorySecondGRPC} {
		connection, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{certificate}})))
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		request := inventoryCatalogTestRequest(domain.InventoryCatalogInterfaces)
		request.PageSize = 128
		page, err := v1.NewInventoryServiceClient(connection).ListInventory(ctx, request)
		if err != nil || page.NextPageToken != "" {
			t.Fatalf("mTLS confirmation catalogue: %v", err)
		}
		found := false
		for _, item := range page.Items {
			row := item.GetObservedInterface()
			if row.Interface.InterfaceId == ref.InterfaceID && row.Observation.IngressPointId == ref.Scope.IngressPointID {
				found = true
				if row.IdentityResolution.GetState() != v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_CONFIRMED || row.Interface.Identity != v1.InventoryInterfaceIdentity_INVENTORY_INTERFACE_IDENTITY_UNCERTAIN {
					t.Fatal("mTLS confirmation rewrote original identity")
				}
			}
		}
		if !found {
			t.Fatal("mTLS confirmation reference missing")
		}
	}
}
