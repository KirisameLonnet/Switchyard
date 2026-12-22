package preview

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

const baseFixture = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"r","order":1,"match":{"sourceGroups":[{"tenantId":"tenant","groupId":"g"}]},"action":{"kind":"block"}}],"addressGroups":[{"tenantId":"tenant","id":"g","members":[{"id":"m","prefix":"192.0.2.1"}]}]}`
const candidateFixture = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"r","order":1,"match":{"sourceGroups":[{"tenantId":"tenant","groupId":"g"}]},"action":{"kind":"route","egress":"egress"}}],"addressGroups":[{"tenantId":"tenant","id":"g","members":[{"id":"m","prefix":"192.0.2.1"}]}]}`

type testAuth struct {
	principal inventory.Principal
	err       error
	calls     atomic.Int32
}

func (a *testAuth) Authenticate(context.Context) (inventory.Principal, error) {
	a.calls.Add(1)
	return a.principal, a.err
}

type queryFunc func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error)

func (f queryFunc) Preview(ctx context.Context, r controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
	return f(ctx, r)
}

func digest(data []byte) string { d := sha256.Sum256(data); return hex.EncodeToString(d[:]) }
func previewFixture(t *testing.T) controller.PreviewIntentResult {
	t.Helper()
	base, candidate := []byte(baseFixture), []byte(candidateFixture)
	bd, cd := digest(base), digest(candidate)
	diff, err := compiler.DiffResolvedIntent("tenant", domain.Snapshot{Kind: domain.SnapshotIntent, Version: "7", Digest: bd, Content: base}, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "candidate", Digest: cd, Content: candidate})
	if err != nil {
		t.Fatal(err)
	}
	return controller.PreviewIntentResult{BaselineRevision: 7, BaselineDigest: bd, CandidateDigest: cd, Difference: diff}
}
func fixture(t *testing.T) (*Service, *testAuth, *atomic.Int32, *v1.PreviewIntentRequest) {
	t.Helper()
	result := previewFixture(t)
	a := &testAuth{principal: inventory.Principal{ID: "actor"}}
	calls := &atomic.Int32{}
	q := queryFunc(func(_ context.Context, request controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
		calls.Add(1)
		if request.TenantID != "tenant" || request.ResourceID != "resource" || request.ActorID != "actor" || request.ExpectedRevision != 7 || string(request.Candidate) != candidateFixture {
			return controller.PreviewIntentResult{}, errors.New("wrong scope")
		}
		return result, nil
	})
	s, err := New(a, q)
	if err != nil {
		t.Fatal(err)
	}
	return s, a, calls, &v1.PreviewIntentRequest{TenantId: "tenant", ResourceId: "resource", ExpectedRevision: 7, Candidate: []byte(candidateFixture)}
}

func TestPreviewScopeContentAndProvenance(t *testing.T) {
	s, _, calls, in := fixture(t)
	got, err := s.preview(context.Background(), in)
	if err != nil || calls.Load() != 1 || got.GetBaselineRevision() != 7 || got.GetCandidateDigest() != digest(in.Candidate) || got.GetBaselineDigest() != digest([]byte(baseFixture)) || got.GetTenantId() != "tenant" || got.GetResourceId() != "resource" {
		t.Fatal("bound preview failed")
	}
	d := got.GetDifference()
	if len(d.GetRules()) != 1 || d.Rules[0].RuleId != "r" || d.Rules[0].Kind != "changed" || !slicesEqual(d.Rules[0].Fields, []string{"action.kind", "action.egress"}) || d.Rules[0].Before.Action.Kind != "block" || d.Rules[0].After.Action.Egress != "egress" || d.Rules[0].After.SourceProvenance[0].GroupPaths[0].TenantId != "tenant" || d.Rules[0].After.SourceProvenance[0].GroupPaths[0].Steps[0].MemberId != "m" {
		t.Fatal("structured diff or provenance lost")
	}
	impact := d.GetPolicyImpact()
	witness := impact.GetFirstChange()
	if impact.GetStatus() != compiler.PolicyImpactComplete || impact.GetChanged() == 0 || witness.GetSource() != "192.0.2.1" ||
		witness.Protocol == nil || witness.GetProtocol() != 0 || witness.DestinationPort != nil ||
		witness.GetBaseline().GetAction().GetKind() != "block" || witness.GetCandidate().GetAction().GetEgress() != "egress" {
		t.Fatalf("preview lost exact policy impact: %+v", impact)
	}
	in.Candidate[0] = '!'
	if got.GetCandidateDigest() != digest([]byte(candidateFixture)) {
		t.Fatal("response aliases request")
	}
}
func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestPreviewFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*testAuth, *v1.PreviewIntentRequest)
		query  func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error)
		code   int
	}{
		{"invalid tenant", func(_ *testAuth, r *v1.PreviewIntentRequest) { r.TenantId = "bad\n" }, nil, 400},
		{"zero revision", func(_ *testAuth, r *v1.PreviewIntentRequest) { r.ExpectedRevision = 0 }, nil, 400},
		{"oversized", func(_ *testAuth, r *v1.PreviewIntentRequest) {
			r.Candidate = make([]byte, controller.MaxCommitIntentBytes+1)
		}, nil, 400},
		{"unknown field", func(_ *testAuth, r *v1.PreviewIntentRequest) { r.ProtoReflect().SetUnknown([]byte{0x28, 1}) }, nil, 400},
		{"unauthenticated", func(a *testAuth, _ *v1.PreviewIntentRequest) {
			a.principal = inventory.Principal{}
			a.err = inventory.ErrUnauthenticated
		}, nil, 401},
		{"mixed auth", func(a *testAuth, _ *v1.PreviewIntentRequest) {
			a.principal = inventory.Principal{}
			a.err = errors.Join(inventory.ErrUnauthenticated, errors.New("private"))
		}, nil, 503},
		{"revision conflict", nil, func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
			return controller.PreviewIntentResult{}, controller.ErrRevisionConflict
		}, 409},
		{"denial", nil, func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
			return controller.PreviewIntentResult{}, controller.ErrForbidden
		}, 403},
		{"missing baseline", nil, func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
			return controller.PreviewIntentResult{}, controller.ErrIntentNotFound
		}, 404},
		{"mixed denial", nil, func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
			return controller.PreviewIntentResult{}, errors.Join(controller.ErrForbidden, controller.ErrOutcomeUnknown)
		}, 503},
		{"candidate mutation", nil, func(_ context.Context, r controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
			r.Candidate[0] ^= 1
			return controller.PreviewIntentResult{}, nil
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a, calls, request := fixture(t)
			if tc.mutate != nil {
				tc.mutate(a, request)
			}
			if tc.query != nil {
				s.query = queryFunc(tc.query)
			}
			out, err := s.preview(context.Background(), request)
			if out != nil || int(kerrors.Code(err)) != tc.code || (err != nil && strings.Contains(err.Error(), "private")) || (tc.mutate != nil && calls.Load() != 0) {
				t.Fatalf("unsafe result: %v", err)
			}
		})
	}
}

func TestPreviewRejectsForgedResultAndOutputOverflow(t *testing.T) {
	for _, mutate := range []func(*controller.PreviewIntentResult){
		func(r *controller.PreviewIntentResult) { r.CandidateDigest = strings.Repeat("0", 64) },
		func(r *controller.PreviewIntentResult) { r.BaselineRevision++ },
		func(r *controller.PreviewIntentResult) { r.Difference.TenantID = "other" },
		func(r *controller.PreviewIntentResult) { r.Difference.Baseline.Version = "other" },
		func(r *controller.PreviewIntentResult) { r.Difference.Baseline.Digest = strings.Repeat("0", 64) },
		func(r *controller.PreviewIntentResult) {
			r.Difference.Rules[0].After.AddressSources.Sources[0].GroupSources[0].TenantID = "other"
		},
		func(r *controller.PreviewIntentResult) {
			r.Difference.BaselineOrder = append(r.Difference.BaselineOrder, strings.Repeat("x", MaxResponseBytes/4))
		},
	} {
		s, _, _, request := fixture(t)
		result := previewFixture(t)
		mutate(&result)
		s.query = queryFunc(func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
			return result, nil
		})
		if out, err := s.preview(context.Background(), request); out != nil || int(kerrors.Code(err)) != 503 {
			t.Fatal("forged or oversized result accepted")
		}
	}
}

func TestPreviewConcurrencyBoundAndRelease(t *testing.T) {
	s, _, _, request := fixture(t)
	result := previewFixture(t)
	entered, release := make(chan struct{}, maxConcurrent), make(chan struct{})
	s.query = queryFunc(func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
		entered <- struct{}{}
		<-release
		return result, nil
	})
	var wg sync.WaitGroup
	for range maxConcurrent {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.preview(context.Background(), request); err != nil {
				t.Error("bounded request failed")
			}
		}()
	}
	for range maxConcurrent {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("slot not entered")
		}
	}
	if out, err := s.preview(context.Background(), request); out != nil || int(kerrors.Code(err)) != 503 {
		t.Fatal("overload did not fail closed")
	}
	close(release)
	wg.Wait()
	s.query = queryFunc(func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
		return result, nil
	})
	if _, err := s.preview(context.Background(), request); err != nil {
		t.Fatal("slot not released")
	}
}

func TestGuardedTLSHTTPAndNoStore(t *testing.T) {
	s, a, calls, request := fixture(t)
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	handler, err := NewHTTPHandler(origin, s)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	defer server.Close()
	body := `{"tenantId":"tenant","resourceId":"resource","expectedRevision":"7","candidate":"` + base64.StdEncoding.EncodeToString(request.Candidate) + `"}`
	call := func(body, requestOrigin, site string) *http.Response {
		t.Helper()
		r, err := http.NewRequest(http.MethodPost, server.URL+"/v1/intent:preview", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if requestOrigin != "" {
			r.Header.Set("Origin", requestOrigin)
		}
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	for _, pair := range [][2]string{{"", "same-origin"}, {"https://attacker.invalid", "cross-site"}, {origin, ""}} {
		r := call(body, pair[0], pair[1])
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if r.StatusCode != 403 || r.Header.Get("Cache-Control") != "no-store" || a.calls.Load() != 0 || calls.Load() != 0 {
			t.Fatal("unguarded browser request accepted")
		}
	}
	for _, invalidBody := range []string{strings.Replace(body, `"tenantId":"tenant"`, `"tenantId":"tenant","tenantId":"other"`, 1), strings.Replace(body, `"tenantId"`, `"tenant_id"`, 1), strings.Replace(body, `"7"`, `7`, 1), strings.Replace(body, `"tenant"`, `"\ud800"`, 1), strings.Replace(body, `"candidate":`, `"unknown":1,"candidate":`, 1)} {
		r := call(invalidBody, origin, "same-origin")
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if r.StatusCode != 400 || r.Header.Get("Cache-Control") != "no-store" || a.calls.Load() != 0 || calls.Load() != 0 {
			t.Fatal("invalid body reached query")
		}
	}
	r := call(body, origin, "same-origin")
	data, err := io.ReadAll(io.LimitReader(r.Body, MaxResponseBytes+1))
	r.Body.Close()
	if err != nil || r.StatusCode != 200 || r.Header.Get("Cache-Control") != "no-store" || len(data) > MaxResponseBytes || a.calls.Load() != 1 || calls.Load() != 1 {
		t.Fatal("valid HTTP preview failed")
	}
	var decoded v1.PreviewIntentResponse
	if (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(data, &decoded) != nil || decoded.GetBaselineRevision() != 7 || decoded.GetCandidateDigest() != digest(request.Candidate) {
		t.Fatal("invalid HTTP preview response")
	}
}

type rawCodec []byte

func (rawCodec) Name() string                  { return "proto" }
func (c rawCodec) Marshal(any) ([]byte, error) { return c, nil }
func (rawCodec) Unmarshal(data []byte, value any) error {
	m, ok := value.(proto.Message)
	if !ok {
		return errors.New("bad response")
	}
	return proto.Unmarshal(data, m)
}

func TestGRPCStrictWireAndClient(t *testing.T) {
	s, _, calls, request := fixture(t)
	server, err := NewGRPCServer(s, insecure.NewCredentials())
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	conn, err := grpc.NewClient("passthrough:///preview", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, err := v1.NewPreviewServiceClient(conn).PreviewIntent(context.Background(), request)
	if err != nil || got.GetBaselineRevision() != 7 || calls.Load() != 1 {
		t.Fatal("gRPC preview failed")
	}
	for _, raw := range [][]byte{
		protowire.AppendString(protowire.AppendTag(nil, 5, protowire.BytesType), "bad"),
		append(protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "a"), protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "b")...),
		protowire.AppendString(protowire.AppendTag(nil, 3, protowire.BytesType), "7"),
	} {
		var reply v1.PreviewIntentResponse
		if validWire(raw) || conn.Invoke(context.Background(), v1.PreviewService_PreviewIntent_FullMethodName, request, &reply, grpc.ForceCodec(rawCodec(raw))) == nil || calls.Load() != 1 {
			t.Fatal("invalid gRPC wire reached query")
		}
	}
}

func TestInvalidConstructorAndCancellation(t *testing.T) {
	var auth *testAuth
	var query queryFunc
	if _, err := New(auth, queryFunc(func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
		return controller.PreviewIntentResult{}, nil
	})); err == nil {
		t.Fatal("nil auth accepted")
	}
	if _, err := New(&testAuth{}, query); err == nil {
		t.Fatal("nil query accepted")
	}
	s, auth2, calls, request := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := s.preview(ctx, request); out != nil || int(kerrors.Code(err)) != 503 || auth2.calls.Load() != 0 || calls.Load() != 0 {
		t.Fatal("canceled request reached dependencies")
	}
	if _, err := NewHTTPHandler("http://invalid", s); err == nil {
		t.Fatal("insecure HTTP configuration accepted")
	}
}

func TestHTTPHandlerPreviewTimeoutBudget(t *testing.T) {
	result := previewFixture(t)
	var gotBudget time.Duration
	var hasDeadline bool
	service, err := New(&testAuth{principal: inventory.Principal{ID: "operator"}}, queryFunc(func(ctx context.Context, _ controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
		var deadline time.Time
		deadline, hasDeadline = ctx.Deadline()
		if hasDeadline {
			gotBudget = time.Until(deadline)
		}
		return result, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	handler, err := NewHTTPHandler(origin, service)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	defer server.Close()
	body := `{"tenantId":"tenant","resourceId":"resource","expectedRevision":"7","candidate":"` + base64.StdEncoding.EncodeToString([]byte(candidateFixture)) + `"}`
	req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/intent:preview", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	if !hasDeadline || gotBudget <= 5*time.Second {
		t.Fatalf("expected preview HTTP context deadline > 5s, got hasDeadline=%t budget=%v", hasDeadline, gotBudget)
	}
}

func TestWithinBudgetAllowsLargeMirroredAddressGroupDiff(t *testing.T) {
	prefixes := make([]netip.Prefix, 0, 4000)
	sources := make([]domain.PolicyAddressSource, 0, 4000)
	for i := 0; i < 4000; i++ {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{1, byte(i >> 8), byte(i & 0xff), 0}), 24)
		prefixes = append(prefixes, p)
		sources = append(sources, domain.PolicyAddressSource{
			Prefix: p,
			GroupSources: []domain.AddressGroupSource{{
				TenantID: "lonnet",
				Path:     []domain.AddressGroupStep{{GroupID: "中国大陆IP", MemberID: "prefix:" + p.String()}},
			}},
		})
	}
	view := &compiler.ResolvedRuleView{
		Rule:           domain.Rule{ID: "direct-lists", Match: domain.Match{Destinations: prefixes}, Action: domain.Action{Kind: domain.ActionRoute, Egress: "direct"}},
		AddressSources: domain.RuleAddressSources{RuleID: "direct-lists", Destinations: sources},
	}
	diff := compiler.ResolvedRuleDiff{
		TenantID:         "lonnet",
		Baseline:         domain.SnapshotRef{Digest: strings.Repeat("a", 64)},
		Candidate:        domain.SnapshotRef{Digest: strings.Repeat("b", 64)},
		BaselineDefault:  domain.Action{Kind: domain.ActionRoute, Egress: "tun1"},
		CandidateDefault: domain.Action{Kind: domain.ActionRoute, Egress: "tun1"},
		Rules:            []compiler.ResolvedRuleChange{{RuleID: "direct-lists", Kind: compiler.RuleChanged, Before: view, After: view}},
	}
	if !withinBudget(diff, MaxResponseBytes) {
		t.Fatal("4000-prefix mirrored group diff exceeded preview response budget")
	}
}
