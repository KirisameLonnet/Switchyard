package inventory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type observationQueryFunc func(context.Context, Principal, domain.InventoryObservationScope, domain.InventorySource) (domain.InventoryObservationView, error)

func (f observationQueryFunc) ReadInventoryObservation(ctx context.Context, p Principal, s domain.InventoryObservationScope, source domain.InventorySource) (domain.InventoryObservationView, error) {
	return f(ctx, p, s, source)
}

func observationFixture(t *testing.T) (*Service, *v1.GetInventoryObservationRequest, *domain.InventoryObservationView, *error) {
	t.Helper()
	req := &v1.GetInventoryObservationRequest{TenantId: "tenant", NodeId: "node", NamespaceId: "namespace", IngressPointId: "point",
		SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: "source", PageSize: 1}
	scope, source := inventoryRequestScope(req)
	snapshot := domain.InventorySnapshot{NativeVersion: "Linux verified-test-build", Complete: true, Visibility: domain.SubjectAggregate, Interfaces: []domain.InventoryInterface{}}
	for i := range 3 {
		snapshot.Interfaces = append(snapshot.Interfaces, domain.InventoryInterface{InterfaceID: fmt.Sprintf("interface-%d", i), Identity: domain.InventoryInterfaceUncertain,
			NativeName: fmt.Sprintf("native%d", i), NativeDescription: "native alias", AddressFamilies: []string{"ipv4", "ipv6"}, Link: domain.InventoryLinkUnknown, MTU: 1500})
	}
	hash, err := snapshot.Hash()
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	proof, err := domain.SignInventoryObservation(domain.InventoryObservation{SchemaVersion: domain.InventoryObservationVersion, AuthorityID: "authority", AuthorityEpoch: "epoch", AuthorityGeneration: 1,
		Scope: scope, Source: source, BootID: uuid.NewString(), Sequence: 1, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), SnapshotHash: hash, Snapshot: snapshot}, key)
	if err != nil {
		t.Fatal(err)
	}
	view := &domain.InventoryObservationView{Freshness: domain.InventoryFresh, LastObservation: &proof}
	var queryErr error
	s, _ := fixture(t)
	s.observations = observationQueryFunc(func(_ context.Context, p Principal, scope domain.InventoryObservationScope, source domain.InventorySource) (domain.InventoryObservationView, error) {
		if p.ID != "actor" || scope != proof.Observation.Scope || source != proof.Observation.Source {
			return domain.InventoryObservationView{}, ErrSubjectForbidden
		}
		return *view, queryErr
	})
	return s, req, view, &queryErr
}

func TestObservationPagesPinProofAndReauthorize(t *testing.T) {
	s, req, view, queryErr := observationFixture(t)
	first, err := s.getInventoryObservation(t.Context(), req)
	if err != nil || len(first.GetInterfaces()) != 1 || first.GetNextPageToken() == "" || first.GetObservation().GetVisibility() != v1.InventoryVisibility_INVENTORY_VISIBILITY_AGGREGATE ||
		first.Interfaces[0].ManagementState != v1.ManagementState_MANAGEMENT_STATE_UNMANAGED || first.GetObservation().GetNativeVersion() != "Linux verified-test-build" {
		t.Fatalf("first page: %+v %v", first, err)
	}
	req.PageToken = first.NextPageToken
	second, err := s.getInventoryObservation(t.Context(), req)
	if err != nil || second.Interfaces[0].InterfaceId == first.Interfaces[0].InterfaceId || second.Observation.ObservationSha256 != first.Observation.ObservationSha256 {
		t.Fatalf("second page: %+v %v", second, err)
	}
	*queryErr = ErrSubjectForbidden
	if _, err := s.getInventoryObservation(t.Context(), req); kerrors.FromError(err).Code != 403 {
		t.Fatalf("page token bypassed revocation: %v", err)
	}
	*queryErr = nil
	req.IngressPointId = "other-point"
	if _, err := s.getInventoryObservation(t.Context(), req); kerrors.FromError(err).Code != 403 {
		t.Fatalf("page token bypassed scope: %v", err)
	}
	req.IngressPointId = "point"
	// A new envelope with identical interfaces must also invalidate the cursor.
	view.LastObservation.Observation.Sequence++
	if _, err := s.getInventoryObservation(t.Context(), req); kerrors.FromError(err).Code != 409 {
		t.Fatalf("new watermark accepted old page: %v", err)
	}
	req.PageToken = ""
	view.Freshness = domain.InventoryStale
	stale, err := s.getInventoryObservation(t.Context(), req)
	if err != nil || stale.Freshness != v1.InventoryFreshness_INVENTORY_FRESHNESS_STALE || stale.Observation.ObservedAt != first.Observation.ObservedAt {
		t.Fatalf("stale proof was hidden or refreshed: %+v %v", stale, err)
	}
	view.Freshness = domain.InventoryUnknown
	view.LastObservation = nil
	unknown, err := s.getInventoryObservation(t.Context(), req)
	if err != nil || unknown.Observation != nil || unknown.Freshness != v1.InventoryFreshness_INVENTORY_FRESHNESS_UNKNOWN {
		t.Fatalf("unknown became an observation: %+v %v", unknown, err)
	}
}

func TestObservationHTTPGeneratedClientAndStrictQuery(t *testing.T) {
	s, req, _, _ := observationFixture(t)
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
	got, err := v1.NewInventoryServiceHTTPClient(client).GetInventoryObservation(t.Context(), req)
	if err != nil || got.GetObservation().GetSourceKey() != "source" || len(got.GetInterfaces()) != 1 {
		t.Fatalf("generated HTTP client: %+v %v", got, err)
	}
	base := "/v1/inventory/observation?tenantId=tenant&nodeId=node&namespaceId=namespace&ingressPointId=point&sourceKind=INVENTORY_SOURCE_KIND_LINUX_NETLINK&sourceKey=source"
	for _, suffix := range []string{"&tenantId=other", "&node_id=other", "&pageSize=01", "&sourceKind=2", "&unknown=value"} {
		w := httptest.NewRecorder()
		server.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base+suffix, nil))
		if w.Code != 400 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("ambiguous query accepted: %s %d %s", suffix, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	server.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base, strings.NewReader("body")))
	if w.Code != 400 {
		t.Fatalf("GET body accepted: %d", w.Code)
	}
}

func TestObservationCodecRejectsAmbiguousWire(t *testing.T) {
	_, req, _, _ := observationFixture(t)
	raw, _ := proto.Marshal(req)
	if err := (subjectCodec{}).Unmarshal(raw, new(v1.GetInventoryObservationRequest)); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range [][]byte{{0x0a, 1, 'x'}, {0x48, 1}, {0x2a, 1, 'x'}} {
		if err := (subjectCodec{}).Unmarshal(append(append([]byte{}, raw...), suffix...), new(v1.GetInventoryObservationRequest)); err == nil {
			t.Fatalf("ambiguous wire accepted: %x", suffix)
		}
	}
}
