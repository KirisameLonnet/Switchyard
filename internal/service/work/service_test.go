package work

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

func TestClaimRouteStageLogsAuthorizationBranchWithoutNativeValues(t *testing.T) {
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	service := &RoutedReceiptService{enrolledStage: func(context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error) {
		return domain.NodeRecoveryScope{}, nil, status.Error(codes.Unavailable, "private-device-config")
	}}
	_, err := service.ClaimRouteStage(t.Context(), &v1.ClaimRouteStageRequest{Permit: []byte("private-request-bytes")})
	if status.Code(err) != codes.Unavailable {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(log.Bytes(), &fields); err != nil || fields["branch"] != "node-admission" ||
		fields["error_type"] == nil || fields["duration_ms"] == nil || fields["grpc_code"] != "Unavailable" ||
		strings.Contains(log.String(), "private-") {
		t.Fatalf("incorrect authorization log: %s (%v)", &log, err)
	}
}

func TestRoutedStageResponseKeepsSignedFailureSeparateFromConfirmation(t *testing.T) {
	code := domain.OPNsenseActivationCheckpoint
	failure := domain.RoutedStageStatus{
		NodeID: "pf-node", NamespaceID: "root", Stage: domain.ActivateIngress, State: "failed",
		FailureCode: code, FailureSummary: domain.OPNsenseActivationFailureSummary(code), FailureAt: "2026-12-04T03:15:12Z",
	}
	status := &domain.RoutedWorkStatus{Phase: domain.RoutedInstallUnknown, DesiredRevision: 1, Stages: []domain.RoutedStageStatus{failure}}
	response, ok := routedWorkResponse(status)
	if !ok || len(response.Stages) != 1 {
		t.Fatal("authorized stage failure was not projected")
	}
	stage := response.Stages[0]
	if stage.GetState() != "failed" || stage.GetFailureCode() != code || stage.GetFailureSummary() != failure.FailureSummary ||
		stage.GetFailureAt() != failure.FailureAt || stage.GetObservedAt() != "" {
		t.Fatalf("wrong stage failure projection: %v", stage)
	}
	status.Stages[0].FailureSummary = "arbitrary native stderr"
	if _, ok := routedWorkResponse(status); ok {
		t.Fatal("unrecognized summary was exposed")
	}
	status.Stages[0].FailureCode, status.Stages[0].FailureSummary, status.Stages[0].FailureAt = "", "", ""
	if _, ok := routedWorkResponse(status); ok {
		t.Fatal("an unsigned stage failure was reported")
	}
}

func TestRoutedStageResponseAllowsOnlyPublicWaitingReasons(t *testing.T) {
	status := &domain.RoutedWorkStatus{Phase: domain.RoutedInstallUnknown, DesiredRevision: 1}
	for _, code := range []string{domain.RouteStageLocalWindowInsufficient, domain.RouteStageProtectionWindowInsufficient,
		string(domain.ErrPFContinuationCapability), string(domain.ErrPFRetainedMeshChanged), string(domain.ErrPFContinuationInactive),
		string(domain.ErrPFRetainedPeerNotReady), string(domain.ErrPFPeerRefreshTimeout)} {
		message := domain.RouteStageWaitingMessage(code)
		status.Stages = []domain.RoutedStageStatus{{NodeID: "node", NamespaceID: "root", Stage: domain.ActivateIngress,
			State: "waiting", WaitingCode: code}}
		response, ok := routedWorkResponse(status)
		if !ok || len(response.Stages) != 1 {
			t.Fatalf("missing stage for %q", code)
		}
		stage := response.Stages[0]
		if stage.GetState() != "waiting" || stage.GetWaitingCode() != code || stage.GetWaitingSummary() != message || stage.GetFailureCode() != "" {
			t.Fatalf("incorrect waiting stage: %v", stage)
		}
		status.Stages[0].WaitingCode = "private native output"
		if _, ok := routedWorkResponse(status); ok {
			t.Fatal("arbitrary waiting code was exposed")
		}
	}
}

const testWorkID = "work-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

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
	row   controller.WorkRecord
	err   error
	calls atomic.Int32
	last  controller.WorkQueryRequest
}

func (q *testQuery) Get(_ context.Context, request controller.WorkQueryRequest) (controller.WorkRecord, error) {
	q.calls.Add(1)
	q.last = request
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

func fixture(t *testing.T) (*Service, *testAuth, *testQuery, *v1.GetCommitWorkRequest) {
	t.Helper()
	a := &testAuth{principal: inventory.Principal{ID: "actor"}}
	q := &testQuery{row: controller.WorkRecord{TenantID: "tenant", ResourceID: "resource", WorkID: testWorkID, Revision: 7}}
	s, err := New(a, q)
	if err != nil {
		t.Fatal(err)
	}
	return s, a, q, &v1.GetCommitWorkRequest{TenantId: "tenant", ResourceId: "resource", WorkId: testWorkID}
}

func TestScopeAndFailureClosed(t *testing.T) {
	s, _, q, req := fixture(t)
	got, err := s.get(context.Background(), req)
	if err != nil || got.GetRevision() != 7 || got.GetWorkId() != testWorkID || q.last != (controller.WorkQueryRequest{TenantID: "tenant", ResourceID: "resource", ActorID: "actor", WorkID: testWorkID}) {
		t.Fatal("authorized scoped lookup failed")
	}
	for _, tc := range []struct {
		name       string
		configure  func(*testAuth, *testQuery, *v1.GetCommitWorkRequest)
		code       int
		queryCalls int32
	}{
		{"invalid tenant", func(_ *testAuth, _ *testQuery, r *v1.GetCommitWorkRequest) { r.TenantId = " tenant" }, 400, 0},
		{"invalid work id", func(_ *testAuth, _ *testQuery, r *v1.GetCommitWorkRequest) { r.WorkId = "work-abc" }, 400, 0},
		{"unknown field", func(_ *testAuth, _ *testQuery, r *v1.GetCommitWorkRequest) {
			r.ProtoReflect().SetUnknown([]byte{0x20, 1})
		}, 400, 0},
		{"unauthenticated", func(a *testAuth, _ *testQuery, _ *v1.GetCommitWorkRequest) {
			a.principal = inventory.Principal{}
			a.err = inventory.ErrUnauthenticated
		}, 401, 0},
		{"contradictory auth", func(a *testAuth, _ *testQuery, _ *v1.GetCommitWorkRequest) { a.err = inventory.ErrUnauthenticated }, 503, 0},
		{"joined auth", func(a *testAuth, _ *testQuery, _ *v1.GetCommitWorkRequest) {
			a.principal = inventory.Principal{}
			a.err = errors.Join(inventory.ErrUnauthenticated, errors.New("unavailable"))
		}, 503, 0},
		{"forbidden", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) {
			q.row = controller.WorkRecord{}
			q.err = controller.ErrForbidden
		}, 403, 1},
		{"not found", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) {
			q.row = controller.WorkRecord{}
			q.err = controller.ErrWorkNotFound
		}, 404, 1},
		{"joined forbidden", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) {
			q.row = controller.WorkRecord{}
			q.err = errors.Join(controller.ErrForbidden, controller.ErrAuthorizationUnknown)
		}, 503, 1},
		{"joined absence", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) {
			q.row = controller.WorkRecord{}
			q.err = errors.Join(controller.ErrWorkNotFound, controller.ErrOutcomeUnknown)
		}, 503, 1},
		{"error with record", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) { q.err = controller.ErrWorkNotFound }, 503, 1},
		{"wrong tenant", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) { q.row.TenantID = "other" }, 503, 1},
		{"wrong resource", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) { q.row.ResourceID = "other" }, 503, 1},
		{"wrong work", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) { q.row.WorkID = "other" }, 503, 1},
		{"zero revision", func(_ *testAuth, q *testQuery, _ *v1.GetCommitWorkRequest) { q.row.Revision = 0 }, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a, q, req := fixture(t)
			tc.configure(a, q, req)
			out, err := s.get(context.Background(), req)
			if out != nil || int(kerrors.Code(err)) != tc.code || q.calls.Load() != tc.queryCalls {
				t.Fatalf("unsafe response: %#v %v", out, err)
			}
		})
	}
}

func TestHTTPStrictQueryAndBody(t *testing.T) {
	s, auth, q, _ := fixture(t)
	server := khttp.NewServer()
	if err := RegisterHTTP(server, s); err != nil {
		t.Fatal(err)
	}
	path := "/v1/commit-work?tenantId=tenant&resourceId=resource&workId=" + url.QueryEscape(testWorkID)
	for _, suffix := range []string{"&tenantId=tenant", "&tenant_id=tenant", "&unknown=1", "&workId=bad", "&broken=%zz"} {
		response := httptest.NewRecorder()
		server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path+suffix, nil))
		if response.Code != 400 || auth.calls.Load() != 0 || q.calls.Load() != 0 {
			t.Fatalf("invalid query reached handler: %d", response.Code)
		}
	}
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, strings.NewReader("x")))
	if response.Code != 400 || auth.calls.Load() != 0 || q.calls.Load() != 0 {
		t.Fatal("GET body accepted")
	}
	response = httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
	if response.Code != 200 || auth.calls.Load() != 1 || q.calls.Load() != 1 {
		t.Fatalf("valid query failed: %d", response.Code)
	}
}

func TestGRPCWireAndClient(t *testing.T) {
	s, _, q, req := fixture(t)
	server, err := NewGRPCServer(s, insecure.NewCredentials())
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	conn, err := grpc.NewClient("passthrough:///work", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := v1.NewWorkServiceClient(conn)
	response, err := client.GetCommitWork(context.Background(), req)
	if err != nil || response.GetRevision() != 7 || q.calls.Load() != 1 {
		t.Fatal("gRPC query failed")
	}
	req.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 4, protowire.VarintType), 1))
	if _, err = client.GetCommitWork(context.Background(), req); err == nil || q.calls.Load() != 1 {
		t.Fatal("unknown wire reached query")
	}
	for _, data := range [][]byte{
		protowire.AppendString(protowire.AppendTag(nil, 4, protowire.BytesType), "bad"),
		append(protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "one"), protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "two")...),
		protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1),
	} {
		if validWire(data) {
			t.Fatal("invalid protobuf wire accepted")
		}
		var reply v1.GetCommitWorkResponse
		if err := conn.Invoke(context.Background(), v1.WorkService_GetCommitWork_FullMethodName, req, &reply, grpc.ForceCodec(rawCodec(data))); err == nil || q.calls.Load() != 1 {
			t.Fatal("invalid protobuf wire reached query over gRPC")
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
	s, a, q, req := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := s.get(ctx, req); out != nil || int(kerrors.Code(err)) != http.StatusServiceUnavailable || a.calls.Load() != 0 || q.calls.Load() != 0 {
		t.Fatal("canceled query reached dependencies")
	}
	var nilService *Service
	if out, err := nilService.get(context.Background(), req); out != nil || int(kerrors.Code(err)) != http.StatusServiceUnavailable {
		t.Fatal("nil service did not fail closed")
	}
}
