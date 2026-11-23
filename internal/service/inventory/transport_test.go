package inventory

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	v1 "switchyard/api/switchyard/v1"
)

// These transports use test doubles. They do not establish that production
// authentication, authorization, persistence or immediate revocation works.
func TestTransportErrorsFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*dependencies)
		httpStatus int
		grpcCode   codes.Code
		reason     string
	}{
		{"authentication", func(d *dependencies) { d.authErr = ErrUnauthenticated }, 401, codes.Unauthenticated, "UNAUTHENTICATED"},
		{"permission", func(d *dependencies) { d.decision = ReadDeny }, 403, codes.PermissionDenied, "PERMISSION_DENIED"},
		{"authorization unavailable", func(d *dependencies) { d.authorizeErr = errors.New("private auth detail") }, 503, codes.Unavailable, "AUTHORIZATION_UNAVAILABLE"},
		{"missing", func(d *dependencies) { d.readErr = ErrSubjectNotFound }, 404, codes.NotFound, "SUBJECT_NOT_FOUND"},
		{"cross tenant read", func(d *dependencies) { d.row.TenantID = "private-tenant" }, 500, codes.Internal, "INVENTORY_INCONSISTENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, deps := fixture(t)
			tc.change(deps)
			httpServer := khttp.NewServer()
			if err := RegisterHTTP(httpServer, service); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			httpServer.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/ingress-subject?tenantId=tenant&subjectId=subject", nil))
			if w.Code != tc.httpStatus || !strings.Contains(w.Body.String(), tc.reason) || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("HTTP status %d body %q", w.Code, w.Body.String())
			}

			listener := bufconn.Listen(1024 * 1024)
			grpcServer := grpc.NewServer()
			if err := RegisterGRPC(grpcServer, service); err != nil {
				t.Fatal(err)
			}
			go func() { _ = grpcServer.Serve(listener) }()
			defer grpcServer.Stop()
			connection, err := grpc.NewClient("passthrough:///inventory", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			got, err := v1.NewInventoryServiceClient(connection).GetIngressSubject(context.Background(), request())
			if got != nil || status.Code(err) != tc.grpcCode || kerrors.FromError(err).Reason != tc.reason || strings.Contains(err.Error(), "private") {
				t.Fatalf("gRPC: %#v, %v", got, err)
			}
		})
	}
}

func TestTransportReturnsAuthorizedSubject(t *testing.T) {
	service, _ := fixture(t)
	httpServer := khttp.NewServer()
	if err := RegisterHTTP(httpServer, service); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	httpServer.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/ingress-subject?tenantId=tenant&subjectId=subject", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "MANAGEMENT_STATE_UNMANAGED") {
		t.Fatalf("HTTP status %d body %q", w.Code, w.Body.String())
	}
	host := httptest.NewServer(httpServer)
	defer host.Close()
	httpClient, err := khttp.NewClient(context.Background(), khttp.WithEndpoint(host.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	httpResponse, err := v1.NewInventoryServiceHTTPClient(httpClient).GetIngressSubject(context.Background(), request())
	if err != nil || httpResponse.GetSubject().GetSubjectId() != "subject" {
		t.Fatalf("generated HTTP client response %#v, %v", httpResponse, err)
	}
	listener := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	if err := RegisterGRPC(grpcServer, service); err != nil {
		t.Fatal(err)
	}
	go func() { _ = grpcServer.Serve(listener) }()
	defer grpcServer.Stop()
	connection, err := grpc.NewClient("passthrough:///inventory", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	got, err := v1.NewInventoryServiceClient(connection).GetIngressSubject(context.Background(), request())
	if err != nil || got.GetSubject().GetTenantId() != "tenant" || got.GetSubject().GetSubjectId() != "subject" || got.GetSubject().GetManagementState() != v1.ManagementState_MANAGEMENT_STATE_UNMANAGED {
		t.Fatalf("gRPC response %#v, %v", got, err)
	}
}

func TestHTTPRejectsAmbiguousQueryBeforeAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
	}{
		{"unknown", "tenantId=tenant&subjectId=subject&other=private-value"},
		{"tenant proto alias", "tenant_id=tenant&subjectId=subject"},
		{"subject proto alias", "tenantId=tenant&subject_id=subject"},
		{"mixed tenant aliases", "tenantId=tenant&tenant_id=private-value&subjectId=subject"},
		{"mixed subject aliases", "tenantId=tenant&subjectId=subject&subject_id=private-value"},
		{"duplicate tenant", "tenantId=tenant&tenantId=private-value&subjectId=subject"},
		{"duplicate subject", "tenantId=tenant&subjectId=subject&subjectId=private-value"},
		{"malformed percent", "tenantId=tenant&subjectId=subject&bad=%ZZ"},
		{"empty tenant", "tenantId=&subjectId=subject"},
		{"missing subject", "tenantId=tenant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, deps := fixture(t)
			server := khttp.NewServer()
			if err := RegisterHTTP(server, service); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/v1/ingress-subject", nil)
			req.URL.RawQuery = tc.query
			w := httptest.NewRecorder()
			server.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "INVALID_REQUEST") || strings.Contains(w.Body.String(), "private") || len(deps.calls) != 0 {
				t.Fatalf("query rejected incorrectly: status %d body %q calls %#v", w.Code, w.Body.String(), deps.calls)
			}
		})
	}
}

func TestServiceCannotBeRegisteredThroughGeneratedHTTPAdapter(t *testing.T) {
	service, _ := fixture(t)
	if _, bypassesValidation := any(service).(v1.InventoryServiceHTTPServer); bypassesValidation {
		t.Fatal("service unexpectedly implements generated HTTP interface")
	}
	if err := RegisterHTTP(nil, service); err == nil {
		t.Fatal("nil HTTP server accepted")
	}
	if err := RegisterHTTP(khttp.NewServer(), nil); err == nil {
		t.Fatal("nil inventory service accepted")
	}
	if err := RegisterGRPC(nil, service); err == nil {
		t.Fatal("nil gRPC registrar accepted")
	}
}

func TestHTTPRegistrationRunsConfiguredMiddleware(t *testing.T) {
	service, deps := fixture(t)
	called := false
	server := khttp.NewServer(khttp.Middleware(func(next middleware.Handler) middleware.Handler {
		return func(context.Context, any) (any, error) {
			called = true
			return nil, kerrors.Forbidden("MIDDLEWARE_DENIED", "Access is denied")
		}
	}))
	if err := RegisterHTTP(server, service); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	server.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/ingress-subject?tenantId=tenant&subjectId=subject", nil))
	if !called || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "MIDDLEWARE_DENIED") || len(deps.calls) != 0 {
		t.Fatalf("middleware bypassed: called %t status %d body %q calls %#v", called, w.Code, w.Body.String(), deps.calls)
	}
}

func TestHTTPRegistrationSetsOperationForExactMiddleware(t *testing.T) {
	service, deps := fixture(t)
	called, operation := false, ""
	server := khttp.NewServer()
	server.Use(v1.OperationInventoryServiceGetIngressSubject, func(next middleware.Handler) middleware.Handler {
		return func(ctx context.Context, request any) (any, error) {
			called = true
			if tr, ok := transport.FromServerContext(ctx); ok {
				operation = tr.Operation()
			}
			return nil, kerrors.Forbidden("EXACT_OPERATION_DENIED", "Access is denied")
		}
	})
	if err := RegisterHTTP(server, service); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	server.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/ingress-subject?tenantId=tenant&subjectId=subject", nil))
	if !called || operation != v1.OperationInventoryServiceGetIngressSubject || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "EXACT_OPERATION_DENIED") || len(deps.calls) != 0 {
		t.Fatalf("exact operation middleware: called %t operation %q status %d body %q calls %#v", called, operation, w.Code, w.Body.String(), deps.calls)
	}
}

func TestHTTPRejectsBodyBeforeAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name    string
		chunked bool
	}{
		{"content length", false},
		{"chunked", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, deps := fixture(t)
			server := khttp.NewServer()
			if err := RegisterHTTP(server, service); err != nil {
				t.Fatal(err)
			}
			host := httptest.NewServer(server)
			defer host.Close()
			req, err := http.NewRequest(http.MethodGet, host.URL+"/v1/ingress-subject?tenantId=tenant&subjectId=subject", strings.NewReader("private-body"))
			if err != nil {
				t.Fatal(err)
			}
			if tc.chunked {
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
			}
			response, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "INVALID_REQUEST") || strings.Contains(string(body), "private-body") || len(deps.calls) != 0 {
				t.Fatalf("body accepted: status %d body %q calls %#v", response.StatusCode, body, deps.calls)
			}
		})
	}
	t.Run("body inconsistent with zero length", func(t *testing.T) {
		service, deps := fixture(t)
		server := khttp.NewServer()
		if err := RegisterHTTP(server, service); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/v1/ingress-subject?tenantId=tenant&subjectId=subject", nil)
		req.Body = io.NopCloser(strings.NewReader("private-body"))
		req.ContentLength = 0
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || len(deps.calls) != 0 {
			t.Fatalf("inconsistent body accepted: status %d calls %#v", w.Code, deps.calls)
		}
	})
}

func TestHTTP2EmptyAndUnknownLengthBodies(t *testing.T) {
	service, deps := fixture(t)
	server := khttp.NewServer()
	if err := RegisterHTTP(server, service); err != nil {
		t.Fatal(err)
	}
	host := httptest.NewUnstartedServer(server)
	host.EnableHTTP2 = true
	host.StartTLS()
	defer host.Close()
	client := host.Client()
	client.Timeout = 4 * time.Second
	url := host.URL + "/v1/ingress-subject?tenantId=tenant&subjectId=subject"
	response, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.ProtoMajor != 2 || response.StatusCode != http.StatusOK || !strings.Contains(string(body), "MANAGEMENT_STATE_UNMANAGED") {
		t.Fatalf("HTTP/2 empty GET: protocol %s status %d body %q, %v", response.Proto, response.StatusCode, body, err)
	}
	deps.calls = nil
	request, err := http.NewRequest(http.MethodGet, url, io.NopCloser(strings.NewReader("private-body")))
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = -1
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.ProtoMajor != 2 || response.StatusCode != http.StatusBadRequest || strings.Contains(string(body), "private-body") || len(deps.calls) != 0 {
		t.Fatalf("HTTP/2 body: protocol %s status %d body %q calls %#v, %v", response.Proto, response.StatusCode, body, deps.calls, err)
	}
	deps.calls = nil
	reader, writer := io.Pipe()
	defer writer.Close()
	request, err = http.NewRequest(http.MethodGet, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = -1
	start := time.Now()
	response, err = client.Do(request)
	if response != nil {
		response.Body.Close()
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond || elapsed > 3*time.Second || len(deps.calls) != 0 || (err == nil && (response == nil || response.StatusCode != http.StatusBadRequest)) {
		t.Fatalf("stalled body was not bounded: duration %v calls %#v error %v", elapsed, deps.calls, err)
	}
}

type countingRequestBody struct{ reads, largestRead int }

func (b *countingRequestBody) Read(p []byte) (int, error) {
	b.reads++
	if len(p) > b.largestRead {
		b.largestRead = len(p)
	}
	p[0] = 'x'
	return 1, nil
}
func (*countingRequestBody) Close() error { return nil }

type deadlineResponseRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *deadlineResponseRecorder) SetReadDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func TestHTTP2BodyProbeHasDeadlineAndOneByteLimit(t *testing.T) {
	service, deps := fixture(t)
	server := khttp.NewServer()
	if err := RegisterHTTP(server, service); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/ingress-subject?tenantId=tenant&subjectId=subject", nil)
	request.ProtoMajor = 2
	request.ContentLength = -1
	body := &countingRequestBody{}
	request.Body = body
	w := &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	server.ServeHTTP(w, request)
	if w.Code != http.StatusBadRequest || body.reads != 1 || body.largestRead != 1 || len(w.deadlines) != 2 || w.deadlines[0].IsZero() || !w.deadlines[1].IsZero() || len(deps.calls) != 0 {
		t.Fatalf("unsafe probe: status %d reads %d max %d deadlines %#v calls %#v", w.Code, body.reads, body.largestRead, w.deadlines, deps.calls)
	}
	request = httptest.NewRequest(http.MethodGet, "/v1/ingress-subject?tenantId=tenant&subjectId=subject", nil)
	request.ProtoMajor = 2
	request.ContentLength = -1
	body = &countingRequestBody{}
	request.Body = body
	w2 := httptest.NewRecorder() // Does not support read deadlines.
	server.ServeHTTP(w2, request)
	if w2.Code != http.StatusBadRequest || body.reads != 0 || len(deps.calls) != 0 {
		t.Fatalf("unsupported deadline read body: status %d reads %d calls %#v", w2.Code, body.reads, deps.calls)
	}
}
