package release

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

// All test auth and storage below are doubles, not production trust roots.
type authFunc func(context.Context) (inventory.Principal, error)

func (f authFunc) Authenticate(ctx context.Context) (inventory.Principal, error) { return f(ctx) }

type grantFunc func(context.Context, string, string, string) (controller.CommitAuthorization, error)

func (f grantFunc) AuthorizeCommit(ctx context.Context, a, t, r string) (controller.CommitAuthorization, error) {
	return f(ctx, a, t, r)
}

type saved struct {
	digest [32]byte
	result controller.CommitResult
}
type fakeStore struct {
	mu      sync.Mutex
	current uint64
	entries map[string]saved
	writes  int
	actor   string
	fail    error
}

func (s *fakeStore) LookupReplay(_ context.Context, r controller.AtomicCommit) (controller.CommitResult, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prior, ok := s.entries[r.IdempotencyKey]
	if !ok {
		return controller.CommitResult{}, false, nil
	}
	if prior.digest != r.Digest {
		return controller.CommitResult{}, false, controller.ErrIdempotencyConflict
	}
	return prior.result, true, nil
}
func (s *fakeStore) CommitIntent(_ context.Context, r controller.AtomicCommit) (controller.CommitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return controller.CommitResult{}, s.fail
	}
	if prior, ok := s.entries[r.IdempotencyKey]; ok {
		if prior.digest != r.Digest {
			return controller.CommitResult{}, controller.ErrIdempotencyConflict
		}
		return prior.result, nil
	}
	if r.Precondition == controller.CreateIfAbsent && s.current != 0 || r.Precondition == controller.UpdateRevision && s.current != r.ExpectedRevision {
		return controller.CommitResult{}, controller.ErrRevisionConflict
	}
	s.current++
	s.writes++
	s.actor = r.ActorID
	result := controller.CommitResult{Revision: s.current, WorkID: fmt.Sprintf("work-%d", s.current)}
	s.entries[r.IdempotencyKey] = saved{r.Digest, result}
	return result, nil
}
func fixture(t *testing.T) (*Service, *fakeStore) {
	t.Helper()
	store := &fakeStore{entries: map[string]saved{}}
	authorizer := grantFunc(func(_ context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
		if tenant != "tenant" || resource != "resource" {
			return controller.CommitAuthorization{}, controller.ErrForbidden
		}
		snap := domain.AuthSnapshot{PGRevision: 4, StateDigest: strings.Repeat("a", 64), PolicyVersion: "v1", PolicyDigest: strings.Repeat("b", 64)}
		fence := domain.AuthFence{TenantID: tenant, AuthorityEpoch: "epoch", Generation: 7, Phase: domain.AuthFenceActive, Snapshot: snap}
		return controller.CommitAuthorization{Fence: domain.ObservedAuthFence{Fence: fence, Revision: 20}, Epoch: domain.TrustedAuthEpoch{TenantID: tenant, Epoch: "epoch", Revision: 30}, Decision: domain.AuthDecisionEvidence{TenantID: tenant, ActorID: actor, ResourceID: resource, Operation: controller.CommitIntentOperation, AuthorityEpoch: "epoch", Generation: 7, Snapshot: snap, Verified: true, Allowed: true}}, nil
	})
	commit, err := controller.NewCommitService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(authFunc(func(context.Context) (inventory.Principal, error) {
		return inventory.Principal{ID: "verified-actor"}, nil
	}), commit)
	if err != nil {
		t.Fatal(err)
	}
	return service, store
}
func request() *v1.SubmitIntentRequest {
	return &v1.SubmitIntentRequest{TenantId: "tenant", ResourceId: "resource", RequestId: "request", IdempotencyKey: "key", Precondition: &v1.SubmitIntentRequest_CreateIfAbsent{CreateIfAbsent: true}, IntentJson: []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)}
}

func TestPublicationUnknownLogsOneSafeDiagnostic(t *testing.T) {
	for _, tt := range []struct {
		name, errorType, summary string
		cause                    error
	}{
		{
			name: "raw error", errorType: "*errors.errorString", summary: "storage did not establish a committed result",
			cause: errors.New("private backend error with a credential"),
		},
		{
			name: "storage diagnostic", errorType: "transaction-compare-rejected", summary: "the publication comparison was rejected",
			cause: controller.PublicationOutcomeUnknown("transaction-compare-rejected", "the publication comparison was rejected"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var events bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&events, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			s, store := fixture(t)
			store.fail = tt.cause
			input := request()
			input.RequestId = "private-request-id"
			input.IdempotencyKey = "private-replay-key"
			result, err := s.submit(context.Background(), input)
			problem := kerrors.FromError(err)
			if result != nil || problem.Code != 503 || problem.Reason != "OUTCOME_UNKNOWN" {
				t.Fatalf("publication returned %v, %v", result, err)
			}

			lines := json.NewDecoder(bytes.NewReader(events.Bytes()))
			var diagnostic map[string]string
			if err := lines.Decode(&diagnostic); err != nil {
				t.Fatal(err)
			}
			if len(diagnostic) != 5 || diagnostic["level"] != "WARN" || diagnostic["msg"] != "policy publication outcome is unknown" ||
				diagnostic["error_type"] != tt.errorType || diagnostic["summary"] != tt.summary {
				t.Fatalf("unexpected log fields: %v", diagnostic)
			}
			if err := lines.Decode(&diagnostic); err != io.EOF || strings.Contains(events.String(), "private-") || strings.Contains(events.String(), "private backend") {
				t.Fatal("expected one log without request identifiers or raw error strings")
			}
		})
	}
}

func TestSubmitAuthScopeAndUnknown(t *testing.T) {
	s, store := fixture(t)
	ctx := context.Background()
	got, err := s.submit(ctx, request())
	if err != nil || got.Revision != 1 || store.actor != "verified-actor" {
		t.Fatalf("submit %#v %v", got, err)
	}
	got, err = s.submit(ctx, request())
	if err != nil || got.Revision != 1 || store.writes != 1 {
		t.Fatalf("replay %#v %v", got, err)
	}
	cross := request()
	cross.TenantId = "other"
	if _, err = s.submit(ctx, cross); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross tenant: %v", err)
	}
	changed := request()
	changed.IntentJson = append(changed.IntentJson, ' ')
	if _, err = s.submit(ctx, changed); status.Code(err) != codes.Aborted {
		t.Fatalf("key conflict: %v (%v)", err, status.Code(err))
	}
	other := request()
	other.IdempotencyKey = "other"
	if _, err = s.submit(ctx, other); status.Code(err) != codes.Aborted {
		t.Fatalf("revision conflict: %v", err)
	}
	other.Precondition = &v1.SubmitIntentRequest_ExpectedRevision{ExpectedRevision: 1}
	store.fail = errors.New("private backend failure")
	if _, err = s.submit(ctx, other); status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), "private") {
		t.Fatalf("unknown: %v", err)
	}
	s.auth = authFunc(func(context.Context) (inventory.Principal, error) {
		return inventory.Principal{}, errors.Join(inventory.ErrUnauthenticated, errors.New("private"))
	})
	if _, err = s.submit(ctx, request()); status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), "private") {
		t.Fatalf("mixed auth: %v", err)
	}
	s.auth = authFunc(func(context.Context) (inventory.Principal, error) {
		return inventory.Principal{ID: "unexpected"}, inventory.ErrUnauthenticated
	})
	if _, err = s.submit(ctx, request()); status.Code(err) != codes.Unavailable || store.writes != 1 {
		t.Fatalf("inconsistent auth: %v", err)
	}
	var create *v1.SubmitIntentRequest_CreateIfAbsent
	var update *v1.SubmitIntentRequest_ExpectedRevision
	for _, precondition := range []any{create, update} {
		r := request()
		switch value := precondition.(type) {
		case *v1.SubmitIntentRequest_CreateIfAbsent:
			r.Precondition = value
		case *v1.SubmitIntentRequest_ExpectedRevision:
			r.Precondition = value
		}
		if _, err = s.submit(ctx, r); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("typed nil: %v", err)
		}
	}
}

func TestHTTPValidationMiddlewareAndClient(t *testing.T) {
	s, store := fixture(t)
	server := khttp.NewServer()
	seen := false
	server.Use(v1.OperationReleaseServiceSubmitIntent, func(next middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			tr, ok := transport.FromServerContext(ctx)
			if !ok || tr.Operation() != v1.OperationReleaseServiceSubmitIntent {
				t.Error("operation missing")
			}
			seen = true
			return next(ctx, req)
		}
	})
	if err := RegisterHTTP(server, s); err != nil {
		t.Fatal(err)
	}
	host := httptest.NewServer(server)
	defer host.Close()
	client, err := khttp.NewClient(context.Background(), khttp.WithEndpoint(host.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	got, err := v1.NewReleaseServiceHTTPClient(client).SubmitIntent(context.Background(), request())
	if err != nil || got.Revision != 1 || !seen || store.actor != "verified-actor" {
		t.Fatalf("client %#v %v", got, err)
	}
	encoded, err := protojson.Marshal(request())
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err = json.Unmarshal(encoded, &obj); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"duplicate":         strings.Replace(string(encoded), `"tenantId":"tenant"`, `"tenantId":"tenant","tenantId":"tenant"`, 1),
		"alias":             strings.Replace(string(encoded), `"tenantId"`, `"tenant_id"`, 1),
		"actor":             strings.Replace(string(encoded), `{`, `{"actorId":"private",`, 1),
		"null":              strings.Replace(string(encoded), `"tenantId":"tenant"`, `"tenantId":null`, 1),
		"oneof":             strings.Replace(string(encoded), `"createIfAbsent":true`, `"createIfAbsent":true,"expectedRevision":"1"`, 1),
		"zero revision":     strings.Replace(string(encoded), `"createIfAbsent":true`, `"expectedRevision":"0"`, 1),
		"numeric revision":  strings.Replace(string(encoded), `"createIfAbsent":true`, `"expectedRevision":1`, 1),
		"overflow revision": strings.Replace(string(encoded), `"createIfAbsent":true`, `"expectedRevision":"18446744073709551616"`, 1),
		"huge":              strings.Repeat("x", MaxHTTPBody+1),
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := http.Post(host.URL+"/v1/intent:submit", "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 400 || strings.Contains(string(b), "private") {
				t.Fatalf("status %d %q", resp.StatusCode, b)
			}
		})
	}
	if store.writes != 1 {
		t.Fatalf("unexpected writes %d", store.writes)
	}
}

func TestGRPCValidationAndBoundedReceiver(t *testing.T) {
	s, store := fixture(t)
	server, err := NewGRPCServer(s, insecure.NewCredentials())
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(2 * 1024 * 1024)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	connection, err := grpc.NewClient("passthrough:///release", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	client := v1.NewReleaseServiceClient(connection)
	got, err := client.SubmitIntent(context.Background(), request())
	if err != nil || got.Revision != 1 {
		t.Fatalf("grpc %#v %v", got, err)
	}
	unknown := request()
	unknown.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 1))
	if _, err = client.SubmitIntent(context.Background(), unknown); status.Code(err) != codes.Internal {
		t.Fatalf("unknown: %v", err)
	}
	large := request()
	large.IntentJson = bytes.Repeat([]byte("x"), MaxGRPCMessage+1)
	if _, err = client.SubmitIntent(context.Background(), large); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("large: %v", err)
	}
	if store.writes != 1 {
		t.Fatalf("unexpected writes %d", store.writes)
	}
}

type rawCodec struct{ data []byte }

func (rawCodec) Name() string                       { return "proto" }
func (c rawCodec) Marshal(any) ([]byte, error)      { return c.data, nil }
func (rawCodec) Unmarshal(data []byte, v any) error { return proto.Unmarshal(data, v.(proto.Message)) }

func TestGRPCRejectsDuplicateWireBeforeAuthentication(t *testing.T) {
	s, store := fixture(t)
	calls := 0
	s.auth = authFunc(func(context.Context) (inventory.Principal, error) {
		calls++
		return inventory.Principal{ID: "actor"}, nil
	})
	server, err := NewGRPCServer(s, insecure.NewCredentials())
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(2 * 1024 * 1024)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	conn, err := grpc.NewClient("passthrough:///release", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	valid, err := proto.Marshal(request())
	if err != nil {
		t.Fatal(err)
	}
	duplicate := protowire.AppendString(protowire.AppendTag(append([]byte(nil), valid...), 1, protowire.BytesType), "other")
	twoPreconditions := protowire.AppendVarint(protowire.AppendTag(append([]byte(nil), valid...), 6, protowire.VarintType), 1)
	for _, wire := range [][]byte{duplicate, twoPreconditions} {
		var response v1.SubmitIntentResponse
		err = conn.Invoke(context.Background(), v1.ReleaseService_SubmitIntent_FullMethodName, request(), &response, grpc.ForceCodec(rawCodec{data: wire}))
		if status.Code(err) != codes.Internal || calls != 0 || store.writes != 0 {
			t.Fatalf("wire not rejected: %v calls=%d writes=%d", err, calls, store.writes)
		}
	}
}

func TestConcurrentGRPCUpdatesEnforceRevision(t *testing.T) {
	s, store := fixture(t)
	server, err := NewGRPCServer(s, insecure.NewCredentials())
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(2 * 1024 * 1024)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	connection, err := grpc.NewClient("passthrough:///release", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	client := v1.NewReleaseServiceClient(connection)
	if _, err = client.SubmitIntent(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for _, key := range []string{"update-a", "update-b"} {
		go func(key string) {
			req := request()
			req.IdempotencyKey = key
			req.Precondition = &v1.SubmitIntentRequest_ExpectedRevision{ExpectedRevision: 1}
			_, err := client.SubmitIntent(context.Background(), req)
			results <- err
		}(key)
	}
	success, conflict := 0, 0
	for range 2 {
		err := <-results
		if err == nil {
			success++
		} else if status.Code(err) == codes.Aborted {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 || store.writes != 2 {
		t.Fatalf("success=%d conflict=%d writes=%d", success, conflict, store.writes)
	}
}
