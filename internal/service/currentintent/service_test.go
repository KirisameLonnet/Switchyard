package currentintent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/service/inventory"
)

type testAuth struct {
	principal inventory.Principal
	err       error
	calls     atomic.Int32
}

func (a *testAuth) Authenticate(context.Context) (inventory.Principal, error) {
	a.calls.Add(1)
	return a.principal, a.err
}

type testQuery struct {
	row    controller.CurrentIntentRecord
	err    error
	calls  atomic.Int32
	last   controller.CurrentIntentRequest
	cancel context.CancelFunc
}

func (q *testQuery) Get(_ context.Context, request controller.CurrentIntentRequest) (controller.CurrentIntentRecord, error) {
	q.calls.Add(1)
	q.last = request
	if q.cancel != nil {
		q.cancel()
	}
	return q.row, q.err
}

type rawCodec []byte

func (rawCodec) Name() string                  { return "proto" }
func (c rawCodec) Marshal(any) ([]byte, error) { return c, nil }
func (rawCodec) Unmarshal(data []byte, value any) error {
	message, ok := value.(proto.Message)
	if !ok {
		return errors.New("invalid response")
	}
	return proto.Unmarshal(data, message)
}

func fixture(t *testing.T) (*Service, *testAuth, *testQuery, *v1.GetCurrentIntentRequest) {
	t.Helper()
	content := []byte{0, 1, 2, 0xff, 'x'}
	digest := sha256.Sum256(content)
	a := &testAuth{principal: inventory.Principal{ID: "actor"}}
	q := &testQuery{row: controller.CurrentIntentRecord{TenantID: "tenant", ResourceID: "resource", Revision: 7, Digest: hex.EncodeToString(digest[:]), Content: content}}
	s, err := New(a, q)
	if err != nil {
		t.Fatal(err)
	}
	return s, a, q, &v1.GetCurrentIntentRequest{TenantId: "tenant", ResourceId: "resource"}
}

func TestScopedReadFreezesExactBytes(t *testing.T) {
	s, _, q, request := fixture(t)
	want := append([]byte(nil), q.row.Content...)
	got, err := s.get(context.Background(), request)
	if err != nil || got.GetRevision() != 7 || got.GetSha256() != q.row.Digest || !bytes.Equal(got.GetIntentJson(), want) || q.last != (controller.CurrentIntentRequest{TenantID: "tenant", ResourceID: "resource", ActorID: "actor"}) {
		t.Fatal("authorized scoped read failed")
	}
	q.row.Content[0] ^= 0xff
	if !bytes.Equal(got.GetIntentJson(), want) {
		t.Fatal("response aliases query bytes")
	}
}

func TestScopeIntegrityAndFailureClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*testAuth, *testQuery, *v1.GetCurrentIntentRequest)
		code      int
		calls     int32
	}{
		{"empty tenant", func(_ *testAuth, _ *testQuery, r *v1.GetCurrentIntentRequest) { r.TenantId = "" }, 400, 0},
		{"invalid resource", func(_ *testAuth, _ *testQuery, r *v1.GetCurrentIntentRequest) { r.ResourceId = "bad\nresource" }, 400, 0},
		{"unknown field", func(_ *testAuth, _ *testQuery, r *v1.GetCurrentIntentRequest) {
			r.ProtoReflect().SetUnknown([]byte{0x18, 1})
		}, 400, 0},
		{"unauthenticated", func(a *testAuth, _ *testQuery, _ *v1.GetCurrentIntentRequest) {
			a.principal = inventory.Principal{}
			a.err = inventory.ErrUnauthenticated
		}, 401, 0},
		{"contradictory auth", func(a *testAuth, _ *testQuery, _ *v1.GetCurrentIntentRequest) { a.err = inventory.ErrUnauthenticated }, 503, 0},
		{"joined auth", func(a *testAuth, _ *testQuery, _ *v1.GetCurrentIntentRequest) {
			a.principal = inventory.Principal{}
			a.err = errors.Join(inventory.ErrUnauthenticated, errors.New("private"))
		}, 503, 0},
		{"forbidden", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) {
			q.row = controller.CurrentIntentRecord{}
			q.err = controller.ErrForbidden
		}, 403, 1},
		{"not found", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) {
			q.row = controller.CurrentIntentRecord{}
			q.err = controller.ErrIntentNotFound
		}, 404, 1},
		{"joined not found", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) {
			q.row = controller.CurrentIntentRecord{}
			q.err = errors.Join(controller.ErrIntentNotFound, controller.ErrOutcomeUnknown)
		}, 503, 1},
		{"joined forbidden", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) {
			q.row = controller.CurrentIntentRecord{}
			q.err = errors.Join(controller.ErrForbidden, controller.ErrAuthorizationUnknown)
		}, 503, 1},
		{"error with record", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) { q.err = controller.ErrIntentNotFound }, 503, 1},
		{"error with empty nonnil content", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) {
			q.row = controller.CurrentIntentRecord{Content: []byte{}}
			q.err = controller.ErrIntentNotFound
		}, 503, 1},
		{"wrong tenant", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) { q.row.TenantID = "other" }, 503, 1},
		{"wrong resource", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) { q.row.ResourceID = "other" }, 503, 1},
		{"zero revision", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) { q.row.Revision = 0 }, 503, 1},
		{"changed bytes", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) { q.row.Content[0] ^= 1 }, 503, 1},
		{"digest case", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) {
			q.row.Digest = strings.ToUpper(q.row.Digest)
		}, 503, 1},
		{"empty content", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) { q.row.Content = nil }, 503, 1},
		{"oversized content", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) {
			q.row.Content = make([]byte, controller.MaxCommitIntentBytes+1)
		}, 503, 1},
		{"fence unknown", func(_ *testAuth, q *testQuery, _ *v1.GetCurrentIntentRequest) {
			q.row = controller.CurrentIntentRecord{}
			q.err = controller.ErrAuthorizationChanged
		}, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a, q, req := fixture(t)
			tc.configure(a, q, req)
			out, err := s.get(context.Background(), req)
			if out != nil || int(kerrors.Code(err)) != tc.code || q.calls.Load() != tc.calls || (err != nil && strings.Contains(err.Error(), "private")) {
				t.Fatalf("unsafe outcome: %v", err)
			}
		})
	}
}

func TestHTTPStrictQueryBodyAndNoStore(t *testing.T) {
	s, auth, q, _ := fixture(t)
	server := khttp.NewServer()
	if err := RegisterHTTP(server, s); err != nil {
		t.Fatal(err)
	}
	path := "/v1/current-intent?tenantId=tenant&resourceId=resource"
	for _, suffix := range []string{"&tenantId=tenant", "&tenant_id=tenant", "&unknown=1", "&resourceId=bad", "&bad=%zz",
		"&revision=0", "&revision=01", "&revision=%2B1", "&revision=18446744073709551616", "&revision=7&revision=8"} {
		response := httptest.NewRecorder()
		server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path+suffix, nil))
		if response.Code != 400 || response.Header().Get("Cache-Control") != "no-store" || auth.calls.Load() != 0 || q.calls.Load() != 0 {
			t.Fatal("invalid query reached dependencies")
		}
	}
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, strings.NewReader("x")))
	if response.Code != 400 || auth.calls.Load() != 0 || q.calls.Load() != 0 {
		t.Fatal("GET body accepted")
	}
	response = httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
	if response.Code != 200 || response.Header().Get("Cache-Control") != "no-store" || auth.calls.Load() != 1 || q.calls.Load() != 1 || !strings.Contains(response.Body.String(), `"intentJson"`) {
		t.Fatalf("valid query failed: %d", response.Code)
	}
	q.row.Revision = 18446744073709551615
	response = httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path+"&revision=18446744073709551615", nil))
	if response.Code != 200 || q.last.Revision != q.row.Revision || !strings.Contains(response.Body.String(), `"revision":"18446744073709551615"`) {
		t.Fatalf("exact uint64 revision was lost: %d", response.Code)
	}
	response = httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path+"&revision=7", nil))
	if response.Code != 503 {
		t.Fatal("an unrelated publication was returned for an exact version read")
	}
	q.row = controller.CurrentIntentRecord{}
	for _, tc := range []struct {
		err    error
		status int
	}{{controller.ErrForbidden, 403}, {controller.ErrOutcomeUnknown, 503}} {
		q.err = tc.err
		response = httptest.NewRecorder()
		server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != tc.status || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("error response must not be cached")
		}
	}
}

func TestHTTP2EmptyAndStreamingBody(t *testing.T) {
	s, auth, query, _ := fixture(t)
	app := khttp.NewServer()
	if err := RegisterHTTP(app, s); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(app)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	path := server.URL + "/v1/current-intent?tenantId=tenant&resourceId=resource"
	request, err := http.NewRequest(http.MethodGet, path, io.NopCloser(strings.NewReader("x")))
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = -1
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.ProtoMajor != 2 || response.StatusCode != 400 || response.Header.Get("Cache-Control") != "no-store" || auth.calls.Load() != 0 || query.calls.Load() != 0 {
		t.Fatal("HTTP/2 nonempty body reached dependencies")
	}
	request, err = http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err = server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.ProtoMajor != 2 || response.StatusCode != 200 || response.Header.Get("Cache-Control") != "no-store" || auth.calls.Load() != 1 || query.calls.Load() != 1 {
		t.Fatal("empty HTTP/2 GET failed")
	}
}

func TestHTTP1ChunkedBodyIsRejected(t *testing.T) {
	s, auth, query, _ := fixture(t)
	app := khttp.NewServer()
	if err := RegisterHTTP(app, s); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(app)
	defer server.Close()
	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/current-intent?tenantId=tenant&resourceId=resource", io.NopCloser(strings.NewReader("x")))
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = -1
	request.TransferEncoding = []string{"chunked"}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.ProtoMajor != 1 || response.StatusCode != 400 || response.Header.Get("Cache-Control") != "no-store" || auth.calls.Load() != 0 || query.calls.Load() != 0 {
		t.Fatal("chunked GET reached dependencies")
	}
}

func TestGRPCWireAndClient(t *testing.T) {
	s, _, q, request := fixture(t)
	server, err := NewGRPCServer(s, insecure.NewCredentials())
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	conn, err := grpc.NewClient("passthrough:///current", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := v1.NewCurrentIntentServiceClient(conn)
	response, err := client.GetCurrentIntent(context.Background(), request)
	if err != nil || response.GetRevision() != 7 || !bytes.Equal(response.GetIntentJson(), q.row.Content) || q.calls.Load() != 1 {
		t.Fatal("gRPC query failed")
	}
	for _, data := range [][]byte{
		protowire.AppendString(protowire.AppendTag(nil, 3, protowire.BytesType), "bad"),
		append(protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "one"), protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "two")...),
		protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1),
	} {
		var reply v1.GetCurrentIntentResponse
		if validWire(data) || conn.Invoke(context.Background(), v1.CurrentIntentService_GetCurrentIntent_FullMethodName, request, &reply, grpc.ForceCodec(rawCodec(data))) == nil || q.calls.Load() != 1 {
			t.Fatal("invalid protobuf wire reached query")
		}
	}
}

func TestInvalidConstructionAndCancellation(t *testing.T) {
	var auth *testAuth
	var query *testQuery
	if _, err := New(auth, &testQuery{}); err == nil {
		t.Fatal("typed nil authenticator accepted")
	}
	if _, err := New(&testAuth{}, query); err == nil {
		t.Fatal("typed nil query accepted")
	}
	s, a, q, request := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := s.get(ctx, request); out != nil || int(kerrors.Code(err)) != 503 || a.calls.Load() != 0 || q.calls.Load() != 0 {
		t.Fatal("canceled query reached dependencies")
	}
	ctx, cancel = context.WithCancel(context.Background())
	q.cancel = cancel
	if out, err := s.get(ctx, request); out != nil || int(kerrors.Code(err)) != 503 {
		t.Fatal("canceled result disclosed")
	}
	var nilService *Service
	if out, err := nilService.get(context.Background(), request); out != nil || int(kerrors.Code(err)) != 503 {
		t.Fatal("nil service did not fail closed")
	}
}
