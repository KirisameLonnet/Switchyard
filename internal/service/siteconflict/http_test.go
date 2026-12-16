package siteconflict

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPHandlerServesReadsAndGuardsTheWrite(t *testing.T) {
	m, _ := NewManager(Config{})
	svc, _ := New(okAuth{}, m)
	h, err := NewHTTPHandler("https://console.example.test", svc)
	if err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/v1/site-replication/conflicts?tenantId=t1", nil))
	if get.Code != 200 || !strings.Contains(get.Body.String(), `"enabled":false`) || !strings.Contains(get.Body.String(), `"groups":[]`) {
		t.Fatalf("%d %s", get.Code, get.Body)
	}
	unknown := httptest.NewRecorder()
	h.ServeHTTP(unknown, httptest.NewRequest(http.MethodGet, "/v1/site-replication/conflicts?tenantId=t1&extra=1", nil))
	if unknown.Code != 400 {
		t.Fatalf("an unknown query parameter is refused: %d", unknown.Code)
	}
	post := httptest.NewRequest(http.MethodPost, "/v1/site-replication/conflict:resolve", strings.NewReader(`{}`))
	post.Header.Set("Content-Type", "application/json")
	post.Header.Set("Origin", "https://evil.example.test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, post)
	if rec.Code < 400 {
		t.Fatalf("a cross-origin write must be refused: %d", rec.Code)
	}
}
