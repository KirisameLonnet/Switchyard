package inventory

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type catalogQueryFunc func(context.Context, Principal, domain.InventoryCatalogQuery) (domain.InventoryCatalogView, error)

func (f catalogQueryFunc) ReadCatalog(ctx context.Context, p Principal, q domain.InventoryCatalogQuery) (domain.InventoryCatalogView, error) {
	return f(ctx, p, q)
}

func TestCatalogPagesPinScopeAndReauthorize(t *testing.T) {
	s, _, observation, _ := observationFixture(t)
	view := domain.InventoryCatalogView{AuthorityEpoch: "epoch", AuthorityGeneration: 1, Complete: true, Observations: []domain.InventoryObservationView{*observation}}
	var denied bool
	s.catalog = catalogQueryFunc(func(_ context.Context, p Principal, q domain.InventoryCatalogQuery) (domain.InventoryCatalogView, error) {
		if denied || p.ID != "actor" {
			return domain.InventoryCatalogView{}, ErrSubjectForbidden
		}
		return view, nil
	})
	req := &v1.ListInventoryRequest{TenantId: "tenant", Kind: v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_INTERFACES, NodeId: "node", PageSize: 1}
	first, err := s.listInventory(t.Context(), req)
	if err != nil || !first.GetComplete() || len(first.GetItems()) != 1 || first.NextPageToken == "" || first.Items[0].GetObservedInterface().GetObservation().GetNativeVersion() != "Linux verified-test-build" {
		t.Fatalf("first page: %+v %v", first, err)
	}
	req.PageToken = first.NextPageToken
	second, err := s.listInventory(t.Context(), req)
	if err != nil || second.Items[0].Id == first.Items[0].Id || second.SnapshotHash != first.SnapshotHash {
		t.Fatalf("second page: %+v %v", second, err)
	}
	denied = true
	if _, err := s.listInventory(t.Context(), req); kerrors.FromError(err).Code != 403 {
		t.Fatalf("page survived revocation: %v", err)
	}
	denied = false
	req.NamespaceId = "namespace"
	if _, err := s.listInventory(t.Context(), req); kerrors.FromError(err).Code != 409 {
		t.Fatalf("cursor accepted another filter: %v", err)
	}
	req.NamespaceId = ""
	view.Observations[0].LastObservation.Observation.Sequence++
	if _, err := s.listInventory(t.Context(), req); kerrors.FromError(err).Code != 409 {
		t.Fatalf("changed observation accepted cursor: %v", err)
	}
	req.PageToken = ""
	view.Observations[0].Freshness = domain.InventoryStale
	stale, err := s.listInventory(t.Context(), req)
	if err != nil || stale.Items[0].GetObservedInterface().Freshness != v1.InventoryFreshness_INVENTORY_FRESHNESS_STALE {
		t.Fatalf("stale hidden: %+v %v", stale, err)
	}
}

func TestCatalogSearchFiltersBeforePaging(t *testing.T) {
	s, _, _, _ := observationFixture(t)
	alias := "Office laptop"
	s.catalog = catalogQueryFunc(func(_ context.Context, _ Principal, q domain.InventoryCatalogQuery) (domain.InventoryCatalogView, error) {
		return domain.InventoryCatalogView{AuthorityEpoch: "epoch", AuthorityGeneration: 1, Complete: true, Subjects: []domain.InventoryCatalogSubject{
			{TenantID: q.TenantID, NodeID: q.NodeID, IngressPointID: "point", SubjectID: "one", ObservedName: "unrelated"},
			{TenantID: q.TenantID, NodeID: q.NodeID, IngressPointID: "point", SubjectID: "two", Alias: &alias, ObservedAddresses: []string{"192.0.2.4/32"}},
			{TenantID: q.TenantID, NodeID: q.NodeID, IngressPointID: "point", SubjectID: "three", ObservedName: "LAPTOP", ObservedAddresses: []string{"2001:db8::/64"}},
		}}, nil
	})
	req := &v1.ListInventoryRequest{TenantId: "tenant", Kind: v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_SUBJECTS, NodeId: "node", PageSize: 1, Search: "laptop"}
	first, err := s.listInventory(t.Context(), req)
	if err != nil || len(first.GetItems()) != 1 || first.NextPageToken == "" || first.Items[0].GetSubject().SubjectId == "one" {
		t.Fatalf("first filtered page: %+v %v", first, err)
	}
	req.PageToken = first.NextPageToken
	second, err := s.listInventory(t.Context(), req)
	if err != nil || len(second.GetItems()) != 1 || second.Items[0].Id == first.Items[0].Id || second.NextPageToken != "" {
		t.Fatalf("second filtered page: %+v %v", second, err)
	}
	req.Search = "2001:db8::4"
	if _, err := s.listInventory(t.Context(), req); kerrors.FromError(err).Code != 409 {
		t.Fatalf("changed search accepted a previous cursor: %v", err)
	}
	req.PageToken = ""
	ip, err := s.listInventory(t.Context(), req)
	if err != nil || len(ip.GetItems()) != 1 || ip.Items[0].GetSubject().SubjectId != "three" {
		t.Fatalf("address selection: %+v %v", ip, err)
	}
}

func TestCatalogHTTPClientAndWireValidation(t *testing.T) {
	s, _, _, _ := observationFixture(t)
	s.catalog = catalogQueryFunc(func(_ context.Context, _ Principal, q domain.InventoryCatalogQuery) (domain.InventoryCatalogView, error) {
		return domain.InventoryCatalogView{AuthorityEpoch: "epoch", AuthorityGeneration: 1, Complete: true, Nodes: []domain.NodeRecoveryScope{{TenantID: q.TenantID, NodeID: "native-node", NamespaceID: "native-namespace"}}}, nil
	})
	server := khttp.NewServer()
	if err := RegisterHTTP(server, s); err != nil {
		t.Fatal(err)
	}
	host := httptest.NewServer(server)
	defer host.Close()
	client, err := khttp.NewClient(t.Context(), khttp.WithEndpoint(host.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	req := &v1.ListInventoryRequest{TenantId: "tenant", Kind: v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_NODES}
	response, err := v1.NewInventoryServiceHTTPClient(client).ListInventory(t.Context(), req)
	if err != nil || len(response.GetItems()) != 1 || response.Items[0].GetNode().NodeId != "native-node" {
		t.Fatalf("generated client: %+v %v", response, err)
	}
	base := "/v1/inventory?tenantId=tenant&kind=INVENTORY_CATALOG_KIND_NODES"
	for _, suffix := range []string{"&tenantId=other", "&unknown=x", "&nodeId=other", "&pageSize=01", "&pageToken=", "&kind=1"} {
		w := httptest.NewRecorder()
		server.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base+suffix, nil))
		if w.Code != 400 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("invalid query %s: %d %s", suffix, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	server.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base, strings.NewReader("body")))
	if w.Code != 400 {
		t.Fatal("accepted GET body")
	}
	raw, _ := proto.Marshal(req)
	if err := (subjectCodec{}).Unmarshal(raw, new(v1.ListInventoryRequest)); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range [][]byte{{0x0a, 1, 'x'}, {0x48, 1}, {0x12, 1, 'x'}} {
		if err := (subjectCodec{}).Unmarshal(append(append([]byte{}, raw...), suffix...), new(v1.ListInventoryRequest)); err == nil {
			t.Fatalf("accepted ambiguous protobuf: %x", suffix)
		}
	}
}

func TestCatalogEmptyObservationAlsoChangesPageDigest(t *testing.T) {
	_, _, observation, _ := observationFixture(t)
	empty := *observation.LastObservation
	empty.Observation.Scope.IngressPointID = "empty-source"
	empty.Observation.Snapshot.Interfaces = []domain.InventoryInterface{}
	empty.Observation.SnapshotHash, _ = empty.Observation.Snapshot.Hash()
	q := domain.InventoryCatalogQuery{TenantID: "tenant", NodeID: "node", Kind: domain.InventoryCatalogInterfaces}
	view := domain.InventoryCatalogView{AuthorityEpoch: "epoch", AuthorityGeneration: 1, Complete: true, Observations: []domain.InventoryObservationView{*observation, {Freshness: domain.InventoryFresh, LastObservation: &empty}}}
	first, err := projectInventoryCatalog(q, view)
	if err != nil {
		t.Fatal(err)
	}
	empty.Observation.Sequence++
	second, err := projectInventoryCatalog(q, view)
	if err != nil || first.SnapshotHash == second.GetSnapshotHash() || len(first.Items) != len(second.GetItems()) {
		t.Fatalf("empty source disappeared from page fence: %+v %v", second, err)
	}
}

func TestClientCatalogKeepsAccessPointsAndEmptySources(t *testing.T) {
	_, _, observation, _ := observationFixture(t)
	base := observation.LastObservation.Observation
	client := domain.InventoryClient{InterfaceID: base.Snapshot.Interfaces[0].InterfaceID, Kind: "lan", LocalKey: "02:00:00:00:00:01", NativeName: "client-one", Addresses: []string{"192.0.2.10/32"}, Sources: []string{"dhcp-v4"}, Visibility: domain.SubjectIndividual, State: "observed"}
	q := domain.InventoryCatalogQuery{TenantID: "tenant", NodeID: "node", Kind: domain.InventoryCatalogClients}
	view := domain.InventoryCatalogView{AuthorityEpoch: "epoch", AuthorityGeneration: 1, Complete: true}
	for _, point := range []string{"lan-a", "lan-b", "empty"} {
		copy := base
		copy.Scope.IngressPointID = point
		row := client
		row.CandidateID = domain.InventoryClientFingerprint(copy.Scope, copy.Source, row)
		copy.Snapshot.Clients = &domain.InventoryClientCensus{SchemaVersion: domain.NativeClientCensusVersion, Complete: true, Interfaces: []string{row.InterfaceID}, Coverage: []string{"dhcp-v4"}, Clients: []domain.InventoryClient{row}}
		if point == "empty" {
			copy.Snapshot.Clients.Clients = []domain.InventoryClient{}
		}
		copy.SnapshotHash, _ = copy.Snapshot.Hash()
		latest := *observation.LastObservation
		latest.Observation = copy
		view.Observations = append(view.Observations, domain.InventoryObservationView{Freshness: domain.InventoryStale, LastObservation: &latest})
	}
	response, err := projectInventoryCatalog(q, view)
	if err != nil || len(response.GetItems()) != 2 || len(response.GetClientSources()) != 3 {
		t.Fatalf("client sources: %+v %v", response, err)
	}
	a, b := response.Items[0].GetDiscoveredClient(), response.Items[1].GetDiscoveredClient()
	if a.Candidate.CandidateId == b.Candidate.CandidateId || a.Observation.IngressPointId == b.Observation.IngressPointId || a.RegisteredSubject != nil || a.Freshness != v1.InventoryFreshness_INVENTORY_FRESHNESS_STALE {
		t.Fatal("client identity was merged, registered, or refreshed without evidence")
	}
	view.Observations[0].LastObservation.Observation.Snapshot.Clients.Clients[0].CandidateID = strings.Repeat("a", 64)
	if _, err := projectInventoryCatalog(q, view); err == nil {
		t.Fatal("accepted client fingerprint from a different scope")
	}
}

func TestCatalogPreservesPointsAndFrozenCandidateProvenance(t *testing.T) {
	empty := ""
	q := domain.InventoryCatalogQuery{TenantID: "tenant", Kind: domain.InventoryCatalogSubjects, NodeID: "node"}
	view := domain.InventoryCatalogView{AuthorityEpoch: "epoch", AuthorityGeneration: 1, Complete: true, Subjects: []domain.InventoryCatalogSubject{{TenantID: "tenant", NodeID: "node", IngressPointID: "a", SubjectID: "role-a", Alias: &empty}, {TenantID: "tenant", NodeID: "node", IngressPointID: "b", SubjectID: "role-b"}}}
	response, err := projectInventoryCatalog(q, view)
	if err != nil || len(response.GetItems()) != 2 || response.Items[0].GetSubject().IngressPointId == response.Items[1].GetSubject().IngressPointId {
		t.Fatalf("roles merged: %+v %v", response, err)
	}
	aliases := 0
	for _, item := range response.Items {
		if item.GetSubject().Alias != nil {
			aliases++
		}
	}
	if aliases != 1 {
		t.Fatal("alias presence lost")
	}
	q = domain.InventoryCatalogQuery{TenantID: "tenant", Kind: domain.InventoryCatalogEgresses, ResourceID: "resource"}
	view = domain.InventoryCatalogView{AuthorityEpoch: "epoch", AuthorityGeneration: 1, Complete: true, InputGeneration: 7, InputDigest: strings.Repeat("a", 64), Egresses: []domain.InventoryEgressCandidate{{EgressID: "exit", NodeID: "node", NamespaceID: "root", NativeInterface: "native0", Availability: "unknown"}}}
	response, err = projectInventoryCatalog(q, view)
	if err != nil || response.InputGeneration != 7 || !response.Items[0].GetEgress().RequiresIdentityConfirmation || response.Items[0].GetEgress().FrozenAvailability != "unknown" {
		t.Fatalf("candidate became confirmed: %+v %v", response, err)
	}
}
