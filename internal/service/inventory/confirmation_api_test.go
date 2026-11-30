package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type confirmerFunc func(context.Context, Principal, domain.InventoryConfirmationRequest) (domain.InventoryInterfaceConfirmation, error)

func (f confirmerFunc) ConfirmInterface(ctx context.Context, p Principal, r domain.InventoryConfirmationRequest) (domain.InventoryInterfaceConfirmation, error) {
	return f(ctx, p, r)
}

func TestConfirmationHTTPRequiresOriginStrictBodyAndIndependentPermission(t *testing.T) {
	s, _, view, _ := observationFixture(t)
	o := view.LastObservation.Observation
	raw, _ := json.Marshal(view.LastObservation)
	sum := sha256.Sum256(raw)
	req := &v1.ConfirmInterfaceIdentityRequest{TenantId: o.Scope.TenantID, NodeId: o.Scope.NodeID, NamespaceId: o.Scope.NamespaceID, IngressPointId: o.Scope.IngressPointID, SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: o.Source.NativeKey, InterfaceId: o.Snapshot.Interfaces[0].InterfaceID, OperationId: "explicit", ObservationSha256: hex.EncodeToString(sum[:])}
	calls := 0
	var denied bool
	s.confirmer = confirmerFunc(func(_ context.Context, p Principal, r domain.InventoryConfirmationRequest) (domain.InventoryInterfaceConfirmation, error) {
		calls++
		if denied {
			return domain.InventoryInterfaceConfirmation{}, ErrSubjectForbidden
		}
		return domain.BuildInventoryInterfaceConfirmation(r, *view.LastObservation, p.ID, r.ExpectedRevision+1, time.Now())
	})
	var handler http.Handler
	host := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer host.Close()
	var err error
	handler, err = NewConfirmationHTTPHandler(host.URL, s)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := protojson.Marshal(req)
	post := func(body []byte, origin bool, want int) {
		t.Helper()
		r, _ := http.NewRequest(http.MethodPost, host.URL+"/v1/inventory/interface:confirm", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if origin {
			r.Header.Set("Origin", host.URL)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		response, err := host.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, _ := io.ReadAll(response.Body)
		if response.StatusCode != want {
			t.Fatalf("status %d want %d: %s", response.StatusCode, want, raw)
		}
		if want == 200 {
			var got v1.ConfirmInterfaceIdentityResponse
			if protojson.Unmarshal(raw, &got) != nil || got.GetConfirmation().GetActorId() != "actor" || got.GetConfirmation().GetRevision() != 1 {
				t.Fatalf("confirmation response: %s", raw)
			}
		}
	}
	post(body, false, 403)
	if calls != 0 {
		t.Fatal("origin rejection consulted mutation")
	}
	post(body, true, 200)
	for _, bad := range []string{
		strings.Replace(string(body), `"tenantId":"tenant"`, `"tenantId":"tenant","tenantId":"other"`, 1),
		strings.Replace(string(body), `"tenantId"`, `"tenant_id"`, 1),
		strings.TrimSuffix(string(body), "}") + `,"actorId":"forged"}`,
		strings.TrimSuffix(string(body), "}") + `,"expectedRevision":"01"}`,
		strings.TrimSuffix(string(body), "}") + `,"expectedRevision":0}`,
		strings.Replace(string(body), `"tenantId":"tenant"`, `"tenantId":null`, 1),
		strings.Replace(string(body), `"tenantId":"tenant"`, `"tenantId":"\ud800"`, 1),
	} {
		before := calls
		post([]byte(bad), true, 400)
		if calls != before {
			t.Fatal("malformed body reached mutation")
		}
	}
	denied = true
	post(body, true, 403)
	wire, _ := proto.Marshal(req)
	if err := (subjectCodec{}).Unmarshal(wire, new(v1.ConfirmInterfaceIdentityRequest)); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]byte{{0x0a, 1, 'x'}, {0x5a, 1, 'x'}, {0x4a, 1, 'x'}, {0x2a, 1, 'x'}} {
		if err := (subjectCodec{}).Unmarshal(append(append([]byte{}, wire...), extra...), new(v1.ConfirmInterfaceIdentityRequest)); err == nil {
			t.Fatalf("accepted ambiguous wire: %x", extra)
		}
	}
}
