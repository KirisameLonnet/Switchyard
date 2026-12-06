package preview

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type stubPreviewAuth struct {
	principal inventory.Principal
	err       error
}

func (s stubPreviewAuth) Authenticate(context.Context) (inventory.Principal, error) {
	return s.principal, s.err
}

type stubPreviewQuery struct {
	err error
}

func (s stubPreviewQuery) Preview(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
	return controller.PreviewIntentResult{}, s.err
}

func capturePreviewLogs(t *testing.T, fn func()) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	fn()
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		records = append(records, rec)
	}
	return records
}

func TestPreviewRejectionStructuredLogs(t *testing.T) {
	secretCandidate := []byte(`{"password":"super-secret-password","token":"Bearer secret-token-123","privateKey":"-----BEGIN \" + \"PRIVATE KEY-----"}`)

	cases := []struct {
		name       string
		auth       stubPreviewAuth
		queryErr   error
		wantCode   string
		wantReason string
		wantScope  string
	}{
		{
			name:       "plan rejected with compile diagnostic",
			auth:       stubPreviewAuth{principal: inventory.Principal{ID: "actor-1"}},
			queryErr:   controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", NodeID: "node-opn-1"}),
			wantCode:   "PLAN_REJECTED",
			wantReason: "stale-input",
			wantScope:  "tenant=tenant-a/resource=policy-1/node=node-opn-1",
		},
		{
			name:       "plan rejected with pf continuation reason",
			auth:       stubPreviewAuth{principal: inventory.Principal{ID: "actor-1"}},
			queryErr:   controller.RejectCompilation(domain.ErrPFRetainedPeerNotReady),
			wantCode:   "PLAN_REJECTED",
			wantReason: string(domain.ErrPFRetainedPeerNotReady),
			wantScope:  "tenant=tenant-a/resource=policy-1",
		},
		{
			name:       "revision conflict",
			auth:       stubPreviewAuth{principal: inventory.Principal{ID: "actor-1"}},
			queryErr:   controller.ErrRevisionConflict,
			wantCode:   "REVISION_CONFLICT",
			wantReason: "revision-conflict",
			wantScope:  "tenant=tenant-a/resource=policy-1",
		},
		{
			name:       "unknown error omits raw secret message",
			auth:       stubPreviewAuth{principal: inventory.Principal{ID: "actor-1"}},
			queryErr:   errors.New("backend failed with Bearer secret-token-123 and password=super-secret-password"),
			wantCode:   "PREVIEW_UNAVAILABLE",
			wantReason: "query-failed",
			wantScope:  "tenant=tenant-a/resource=policy-1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := New(tc.auth, stubPreviewQuery{err: tc.queryErr})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			var rawOut bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&rawOut, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			_, err = svc.preview(context.Background(), &v1.PreviewIntentRequest{
				TenantId:         "tenant-a",
				ResourceId:       "policy-1",
				ExpectedRevision: 3,
				Candidate:        secretCandidate,
			})
			if err == nil {
				t.Fatal("expected preview rejection error")
			}

			logged := rawOut.String()
			for _, forbidden := range []string{"super-secret-password", "secret-token-123", "BEGIN PRIVATE KEY"} {
				if strings.Contains(logged, forbidden) {
					t.Fatalf("log leaked sensitive string %q: %s", forbidden, logged)
				}
			}

			var rec map[string]any
			if err := json.Unmarshal([]byte(strings.TrimSpace(logged)), &rec); err != nil {
				t.Fatalf("unmarshal log: %v (%s)", err, logged)
			}
			if rec["code"] != tc.wantCode {
				t.Fatalf("code = %v, want %s", rec["code"], tc.wantCode)
			}
			if rec["reason"] != tc.wantReason {
				t.Fatalf("reason = %v, want %s", rec["reason"], tc.wantReason)
			}
			if rec["scope"] != tc.wantScope {
				t.Fatalf("scope = %v, want %s", rec["scope"], tc.wantScope)
			}
			if _, ok := rec["operationId"]; !ok {
				t.Fatalf("expected operationId field in log: %v", rec)
			}
		})
	}
}

func TestPreviewHTTPRejectionLogsWithoutBodyLeak(t *testing.T) {
	svc, err := New(stubPreviewAuth{principal: inventory.Principal{ID: "actor-1"}}, stubPreviewQuery{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var handler http.Handler
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	handler, err = NewHTTPHandler(server.URL, svc)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	records := capturePreviewLogs(t, func() {
		req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/intent:preview", strings.NewReader(`{"secret":"top-secret-cred"}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Origin", server.URL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/json")
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
	})
	if len(records) == 0 {
		t.Fatal("expected structured rejection log")
	}
	raw, _ := json.Marshal(records)
	if strings.Contains(string(raw), "top-secret-cred") {
		t.Fatalf("HTTP rejection log leaked request body: %s", string(raw))
	}
	if records[0]["code"] != "INVALID_REQUEST" || records[0]["reason"] != "invalid-body" || records[0]["scope"] != "http" {
		t.Fatalf("unexpected log record: %v", records[0])
	}
	if _, ok := records[0]["operationId"]; !ok {
		t.Fatalf("expected operationId field in HTTP rejection log: %v", records[0])
	}
}
