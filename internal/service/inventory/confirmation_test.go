package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func TestConfirmationProjectionInvalidatesPageAndPreservesSignedIdentity(t *testing.T) {
	s, _, observation, _ := observationFixture(t)
	view := domain.InventoryCatalogView{AuthorityEpoch: "epoch", AuthorityGeneration: 1, Complete: true, Observations: []domain.InventoryObservationView{*observation}, InterfaceIdentities: map[string]domain.InventoryInterfaceIdentityView{}}
	s.catalog = catalogQueryFunc(func(context.Context, Principal, domain.InventoryCatalogQuery) (domain.InventoryCatalogView, error) {
		return view, nil
	})
	req := &v1.ListInventoryRequest{TenantId: "tenant", Kind: v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_INTERFACES, NodeId: "node", PageSize: 1}
	first, err := s.listInventory(t.Context(), req)
	if err != nil || first.NextPageToken == "" || first.Items[0].GetObservedInterface().GetIdentityResolution().GetState() != v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION {
		t.Fatalf("unconfirmed page: %+v %v", first, err)
	}
	o := observation.LastObservation.Observation
	ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: o.Snapshot.Interfaces[0].InterfaceID}
	raw, _ := json.Marshal(observation.LastObservation)
	sum := sha256.Sum256(raw)
	confirmation, err := domain.BuildInventoryInterfaceConfirmation(domain.InventoryConfirmationRequest{Reference: ref, OperationID: "explicit-confirmation", ObservationSHA256: hex.EncodeToString(sum[:])}, *observation.LastObservation, "operator", 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	view.InterfaceIdentities[ref.Digest()] = domain.InventoryInterfaceIdentityView{Confirmation: &confirmation}
	req.PageToken = first.NextPageToken
	if _, err := s.listInventory(t.Context(), req); kerrors.FromError(err).Code != 409 {
		t.Fatalf("confirmation changed during old pagination: %v", err)
	}
	req.PageToken = ""
	req.PageSize = 128
	assert := func(want v1.InventoryIdentityState) {
		t.Helper()
		response, err := s.listInventory(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range response.Items {
			row := item.GetObservedInterface()
			if row.Interface.InterfaceId != ref.InterfaceID {
				continue
			}
			if row.IdentityResolution.GetState() != want || row.IdentityResolution.GetConfirmation().GetObservationSha256() != confirmation.ObservationSHA256 || row.Interface.Identity != v1.InventoryInterfaceIdentity_INVENTORY_INTERFACE_IDENTITY_UNCERTAIN || row.Interface.ManagementState != v1.ManagementState_MANAGEMENT_STATE_UNMANAGED {
				t.Fatalf("confirmation mutated observation or lost scope: %+v", row)
			}
			return
		}
		t.Fatal("confirmed interface missing")
	}
	assert(v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_CONFIRMED)
	view.Observations[0].Freshness = domain.InventoryStale
	assert(v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_STALE)
}
