package sessionauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"switchyard/internal/auth/login"
	"switchyard/internal/auth/oidc"
	"switchyard/internal/service/inventory"
)

const testIssuer = "https://issuer.example.test"
const testClient = "test-client"

type fakeReader struct {
	calls         int
	last          login.Digest
	session       login.Session
	err           error
	cancel        context.CancelFunc
	returnOnError bool
}

func (s *fakeReader) Get(_ context.Context, id login.Digest) (login.Session, error) {
	s.calls++
	s.last = id
	if s.cancel != nil {
		s.cancel()
	}
	if s.err != nil {
		if s.returnOnError {
			return s.session, s.err
		}
		return login.Session{}, s.err
	}
	v := s.session
	if v.ID == (login.Digest{}) {
		v.ID = id
	}
	return v, nil
}
func testReader() *fakeReader {
	return &fakeReader{session: login.Session{Identity: oidc.Identity{Issuer: testIssuer, Subject: "alice", ClientID: testClient}, ExpiresAt: time.Now().Add(time.Hour)}}
}
func rawCookie() string { return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32))) }

func callHTTP(t *testing.T, a *Authenticator, target string, headers ...string) (inventory.Principal, error) {
	t.Helper()
	var principal inventory.Principal
	var result error
	server := khttp.NewServer()
	server.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		principal, result = a.Authenticate(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for _, h := range headers {
		req.Header.Add("Cookie", h)
	}
	server.ServeHTTP(httptest.NewRecorder(), req)
	return principal, result
}
func mustAuthenticator(t *testing.T, reader Reader) *Authenticator {
	t.Helper()
	a, err := NewRestricted(reader, testIssuer, testClient)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestHTTPSCookieBindsAuthenticatedIdentity(t *testing.T) {
	reader := testReader()
	a := mustAuthenticator(t, reader)
	raw := rawCookie()
	principal, err := callHTTP(t, a, "https://app.test/identity?tenant=attacker", "other=one; "+sessionCookie+"="+raw)
	if err != nil || principal.ID != principalID(testIssuer, "alice") || reader.calls != 1 || reader.last != login.Digest(sha256.Sum256([]byte(raw))) {
		t.Fatalf("valid cookie not bound to identity: %+v %v", principal, err)
	}
	if len(principal.ID) > 256 || strings.Contains(principal.ID, "alice") || strings.Contains(principal.ID, raw) {
		t.Fatal("invalid principal representation")
	}
}

func TestCookieRejectsMissingDuplicateAndMalformed(t *testing.T) {
	raw := rawCookie()
	cases := [][]string{
		nil, {"other=one"}, {sessionCookie + "="}, {sessionCookie + "=bad"},
		{sessionCookie + "=\"" + raw + "\""}, {sessionCookie + "=" + raw, sessionCookie + "=" + raw},
		{sessionCookie + "=" + raw + "; " + sessionCookie + "=" + raw},
		{sessionCookie + "=" + raw + "; broken"}, {strings.Repeat("x", maxCookieBytes+1)},
	}
	for _, headers := range cases {
		reader := testReader()
		principal, err := callHTTP(t, mustAuthenticator(t, reader), "https://app.test/identity", headers...)
		if err != inventory.ErrUnauthenticated || principal != (inventory.Principal{}) || reader.calls != 0 {
			t.Fatalf("invalid cookie accepted: %v", err)
		}
	}
	reader := testReader()
	_, err := callHTTP(t, mustAuthenticator(t, reader), "http://app.test/identity", sessionCookie+"="+raw)
	if err != inventory.ErrUnauthenticated || reader.calls != 0 {
		t.Fatal("insecure HTTP accepted")
	}
}

func TestReaderFailuresAndScopeMismatchFailClosed(t *testing.T) {
	tests := []struct {
		name   string
		change func(*fakeReader)
		want   error
	}{
		{"inactive", func(r *fakeReader) { r.err = fmt.Errorf("wrapped: %w", ErrInactive) }, inventory.ErrUnauthenticated},
		{"inactive with contradictory session", func(r *fakeReader) { r.err = ErrInactive; r.returnOnError = true }, ErrUnavailable},
		{"mixed inactive and failure", func(r *fakeReader) { r.err = errors.Join(ErrInactive, errors.New("backend")) }, ErrUnavailable},
		{"failure", func(r *fakeReader) { r.err = errors.New("backend") }, ErrUnavailable},
		{"wrong digest", func(r *fakeReader) { r.session.ID[0] = 1 }, ErrUnavailable},
		{"wrong issuer", func(r *fakeReader) { r.session.Identity.Issuer = "https://other.test" }, ErrUnavailable},
		{"wrong audience", func(r *fakeReader) { r.session.Identity.ClientID = "other" }, ErrUnavailable},
		{"empty subject", func(r *fakeReader) { r.session.Identity.Subject = "" }, ErrUnavailable},
		{"unicode subject", func(r *fakeReader) { r.session.Identity.Subject = "é" }, ErrUnavailable},
		{"expired", func(r *fakeReader) { r.session.ExpiresAt = time.Now().Add(-time.Second) }, ErrUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := testReader()
			tc.change(reader)
			p, err := callHTTP(t, mustAuthenticator(t, reader), "https://app.test/identity", sessionCookie+"="+rawCookie())
			if p != (inventory.Principal{}) || err != tc.want {
				t.Fatalf("unexpected classification: %v", err)
			}
		})
	}
}

type forgedTransport struct {
	kind    transport.Kind
	request *http.Request
}

func (f forgedTransport) Kind() transport.Kind          { return f.kind }
func (forgedTransport) Endpoint() string                { return "" }
func (forgedTransport) Operation() string               { return "" }
func (forgedTransport) RequestHeader() transport.Header { return nil }
func (forgedTransport) ReplyHeader() transport.Header   { return nil }
func (f forgedTransport) Request() *http.Request        { return f.request }
func (forgedTransport) PathTemplate() string            { return "" }

func TestForgedAndGRPCContextsRejected(t *testing.T) {
	reader := testReader()
	a := mustAuthenticator(t, reader)
	req := httptest.NewRequest(http.MethodGet, "https://app.test/identity", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: rawCookie()})
	for _, ctx := range []context.Context{
		context.Background(),
		transport.NewServerContext(context.Background(), forgedTransport{kind: transport.KindHTTP, request: req}),
		transport.NewServerContext(context.Background(), forgedTransport{kind: transport.KindGRPC, request: req}),
		transport.NewServerContext(context.Background(), &khttp.Transport{}),
	} {
		p, err := a.Authenticate(ctx)
		if p != (inventory.Principal{}) || err != inventory.ErrUnauthenticated || reader.calls != 0 {
			t.Fatalf("forged context accepted: %v", err)
		}
	}
}

func TestCancellationAndConstruction(t *testing.T) {
	var typedNil *fakeReader
	if _, err := NewRestricted(typedNil, testIssuer, testClient); err == nil {
		t.Fatal("typed nil reader accepted")
	}
	if _, err := NewRestricted(testReader(), "http://issuer.example.test", testClient); err == nil {
		t.Fatal("insecure issuer accepted")
	}
	var nilAuthenticator *Authenticator
	if _, err := nilAuthenticator.Authenticate(context.Background()); err != ErrUnavailable {
		t.Fatal("nil authenticator accepted")
	}
	reader := testReader()
	a := mustAuthenticator(t, reader)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Authenticate(ctx); err != context.Canceled || reader.calls != 0 {
		t.Fatal("canceled request reached reader")
	}
	// Cancellation while the reader is running must win even if it returns a session.
	ctx, cancel = context.WithCancel(context.Background())
	reader.cancel = cancel
	server := khttp.NewServer()
	var got error
	server.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) { _, got = a.Authenticate(r.Context()); w.WriteHeader(204) })
	req := httptest.NewRequest(http.MethodGet, "https://app.test/identity", nil).WithContext(ctx)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: rawCookie()})
	server.ServeHTTP(httptest.NewRecorder(), req)
	if got != context.Canceled {
		t.Fatalf("reader cancellation lost: %v", got)
	}
}

func TestPrincipalMappingIsScopedAndUnambiguous(t *testing.T) {
	a := principalID("https://issuer.test/a", "b")
	for _, other := range []string{principalID("https://issuer.test/", "ab"), principalID("https://other.test/a", "b"), principalID("https://issuer.test/a", "c")} {
		if a == other {
			t.Fatal("distinct verified identities collided")
		}
	}
	if a != principalID("https://issuer.test/a", "b") {
		t.Fatal("mapping not deterministic")
	}
}

type integrationAuthorizer struct {
	decision        inventory.ReadDecision
	calls           int
	principal       inventory.Principal
	tenant, subject string
}

func (a *integrationAuthorizer) AuthorizeRead(_ context.Context, p inventory.Principal, tenant, subject string) (inventory.ReadDecision, error) {
	a.calls++
	a.principal, a.tenant, a.subject = p, tenant, subject
	return a.decision, nil
}

type integrationSubjectReader struct{ calls int }

func (r *integrationSubjectReader) GetSubject(_ context.Context, tenant, subject string) (*inventory.SubjectRecord, error) {
	r.calls++
	return &inventory.SubjectRecord{TenantID: tenant, SubjectID: subject, NodeID: "node", IngressPointID: "ingress", State: inventory.Managed}, nil
}

func TestInventoryStillRequiresScopedAuthorization(t *testing.T) {
	sessions := testReader()
	authorizer := &integrationAuthorizer{decision: inventory.ReadAllow}
	reader := &integrationSubjectReader{}
	service, err := inventory.New(mustAuthenticator(t, sessions), authorizer, reader)
	if err != nil {
		t.Fatal(err)
	}
	server := khttp.NewServer()
	if err := inventory.RegisterHTTP(server, service); err != nil {
		t.Fatal(err)
	}
	call := func(withCookie bool) int {
		req := httptest.NewRequest(http.MethodGet, "https://app.test/v1/ingress-subject?tenantId=tenant-b&subjectId=subject-b", nil)
		if withCookie {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: rawCookie()})
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		return w.Code
	}
	if got := call(true); got != http.StatusOK || reader.calls != 1 || authorizer.calls != 1 || authorizer.principal.ID != principalID(testIssuer, "alice") || authorizer.tenant != "tenant-b" || authorizer.subject != "subject-b" {
		t.Fatalf("scoped authorization not called correctly: status %d", got)
	}
	authorizer.decision = inventory.ReadDeny
	if got := call(true); got != http.StatusForbidden || reader.calls != 1 || authorizer.calls != 2 {
		t.Fatalf("denied resource was read: status %d", got)
	}
	if got := call(false); got != http.StatusUnauthorized || authorizer.calls != 2 || reader.calls != 1 {
		t.Fatalf("missing identity reached authorization: status %d", got)
	}
}

func TestRealLoopbackTLSServer(t *testing.T) {
	reader := testReader()
	auth := mustAuthenticator(t, reader)
	server := khttp.NewServer()
	server.HandleFunc("/identity", func(w http.ResponseWriter, r *http.Request) {
		principal, err := auth.Authenticate(r.Context())
		if err != nil || principal.ID != principalID(testIssuer, "alice") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	tlsServer := httptest.NewTLSServer(server)
	defer tlsServer.Close()
	req, err := http.NewRequest(http.MethodGet, tlsServer.URL+"/identity", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: rawCookie()})
	resp, err := tlsServer.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || reader.calls != 1 {
		t.Fatalf("TLS authentication failed: %d", resp.StatusCode)
	}
}
