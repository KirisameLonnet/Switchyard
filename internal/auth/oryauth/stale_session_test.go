package oryauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"switchyard/internal/controller"
	workservice "switchyard/internal/service/work"
)

type staleSessionLedger struct {
	SessionLedger
	holdErr      error
	deniedProof  CookieProof
	proofErr     error
	proofLookups atomic.Int32
}

func (l *staleSessionLedger) Hold(context.Context, SessionRef) (func(), error) {
	if l.holdErr != nil {
		return nil, l.holdErr
	}
	return func() {}, nil
}

func (l *staleSessionLedger) CookieInactive(_ context.Context, proof CookieProof) (bool, error) {
	l.proofLookups.Add(1)
	return proof == l.deniedProof, l.proofErr
}

type staleSessionWorkQuery struct{ calls atomic.Int32 }

func (q *staleSessionWorkQuery) Get(_ context.Context, request controller.WorkQueryRequest) (controller.WorkRecord, error) {
	q.calls.Add(1)
	return controller.WorkRecord{
		TenantID: request.TenantID, ResourceID: request.ResourceID, WorkID: request.WorkID, Revision: 5,
	}, nil
}

func TestStaleSessionHTTPClassification(t *testing.T) {
	const unauthorized = `{"error":{"code":401,"message":"The request could not be authorized","reason":"No valid session credentials found in the request.","status":"Unauthorized"}}`
	valid := strings.Replace(responseJSON(), `"traits":{}`, `"traits":{"username":"local-admin"}`, 1)
	for _, test := range []struct {
		name                 string
		whoami               int
		body                 string
		inactive, knownProof bool
		proofError           error
		unreachable, timeout bool
		want                 int
		wantProofLookups     int32
	}{
		{name: "self-password old cookie", whoami: 200, body: valid, inactive: true, want: 401},
		{name: "admin-reset old cookie", whoami: 401, body: unauthorized, knownProof: true, want: 401, wantProofLookups: 1},
		{name: "fresh session", whoami: 200, body: valid, want: 200},
		{name: "self-password old cookie during upstream 5xx", whoami: 500, body: unauthorized, inactive: true, knownProof: true, want: 503},
		{name: "admin-reset old cookie during upstream 5xx", whoami: 500, body: unauthorized, knownProof: true, want: 503},
		{name: "known old cookie when upstream unreachable", whoami: 401, body: unauthorized, knownProof: true, unreachable: true, want: 503},
		{name: "known old cookie when upstream times out", whoami: 401, body: unauthorized, knownProof: true, timeout: true, want: 503},
		{name: "remote 401 without local evidence", whoami: 401, body: unauthorized, want: 503, wantProofLookups: 1},
		{name: "remote 401 when ledger unavailable", whoami: 401, body: unauthorized, knownProof: true, proofError: ErrUnavailable, want: 503, wantProofLookups: 1},
		{name: "ambiguous response despite known old cookie", whoami: 401, body: `{"error":{"code":401,"Code":401}}`, knownProof: true, want: 503},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider := startOry(t, test.whoami, test.body)
			roots := x509.NewCertPool()
			roots.AddCert(provider.server.Certificate())
			ledger := &staleSessionLedger{proofErr: test.proofError}
			if test.inactive {
				ledger.holdErr = ErrInactive
			}
			key := bytes.Repeat([]byte{1}, sha256.Size)
			auth, err := NewProduction(provider.server.URL, cookieName, "local-installation-id", roots, ledger, key, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(auth.client.GetConfig().HTTPClient.CloseIdleConnections)
			if test.knownProof {
				ledger.deniedProof = auth.cookieProof(cookieValue)
				if ledger.deniedProof == sha256.Sum256([]byte(cookieValue)) {
					t.Fatal("Cookie proof must be keyed")
				}
			}
			if test.unreachable {
				provider.server.Close()
			}
			if test.timeout {
				provider.mu.Lock()
				defer provider.mu.Unlock()
				auth.client.GetConfig().HTTPClient.Timeout = 50 * time.Millisecond
			}

			query := &staleSessionWorkQuery{}
			service, err := workservice.New(auth, query)
			if err != nil {
				t.Fatal(err)
			}
			app := khttp.NewServer()
			if err := workservice.RegisterHTTP(app, service); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewTLSServer(auth.GuardHTTP(app))
			defer server.Close()
			workID := "work-" + strings.Repeat("1", 64)
			req, err := http.NewRequest(http.MethodGet, server.URL+"/v1/commit-work?tenantId=tenant-a&resourceId=resource-a&workId="+workID, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(&http.Cookie{Name: cookieName, Value: cookieValue})
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if got := ledger.proofLookups.Load(); got != test.wantProofLookups {
				t.Fatalf("local proof queries = %d, want %d", got, test.wantProofLookups)
			}
			if resp.StatusCode != test.want {
				t.Fatalf("protected Work returned HTTP %d, want %d", resp.StatusCode, test.want)
			}
			calls, returned := query.calls.Load(), bytes.Contains(body, []byte(workID))
			if test.want == http.StatusOK {
				if calls != 1 || !returned {
					t.Fatal("fresh admitted session did not read the protected Work")
				}
			} else if calls != 0 || returned {
				t.Fatal("rejected session reached the protected Work")
			}
		})
	}
}
