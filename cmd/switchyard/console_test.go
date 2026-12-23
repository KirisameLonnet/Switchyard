package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestConsoleLoadsPublishedDocumentWithoutRestart(t *testing.T) {
	directory := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("index.html", `<script src="/umi.old.js"></script>`)
	write("umi.old.js", "/* previous build */")
	handler, err := openConsole(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(handler.close)
	check := func(path, value string) {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), value) {
			t.Fatalf("%s returned %d, expected %q in %q", path, response.Code, value, response.Body.String())
		}
	}
	check("/subjects", "/umi.old.js")
	write("umi.new.js", "/* current build */")
	write("index.pending", `<script src="/umi.new.js"></script>`)
	if err := os.Rename(filepath.Join(directory, "index.pending"), filepath.Join(directory, "index.html")); err != nil {
		t.Fatal(err)
	}
	check("/settings", "/umi.new.js")
	check("/umi.new.js", "current build")
	check("/umi.old.js", "previous build")
}

func TestConsoleServesOnlyDeclaredPWAAssets(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"index.html", "manifest.webmanifest", "app-icon-192.png", "app-icon-512.png", "other.png"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	handler, err := openConsole(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(handler.close)
	for name, contentType := range map[string]string{
		"manifest.webmanifest": "application/manifest+json",
		"app-icon-192.png":     "image/png",
		"app-icon-512.png":     "image/png",
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/"+name, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != contentType {
			t.Errorf("%s: got %d and %q", name, response.Code, response.Header().Get("Content-Type"))
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/other.png", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("unlisted icon returned %d", response.Code)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/subjects", nil))
	if !strings.Contains(response.Header().Get("Content-Security-Policy"), "manifest-src 'self';") {
		t.Fatal("console CSP does not allow its own manifest")
	}
}

func TestConsoleServesEveryDeclaredWebRoute(t *testing.T) {
	config, err := os.ReadFile("../../web/.umirc.ts")
	if err != nil {
		t.Fatal(err)
	}
	declared := regexp.MustCompile(`\bpath:`).FindAll(config, -1)
	routes := regexp.MustCompile(`\bpath:\s*['"]([^'"]*)['"]`).FindAllSubmatch(config, -1)
	if len(routes) == 0 || len(routes) != len(declared) {
		t.Fatalf("parsed %d of %d declared routes", len(routes), len(declared))
	}
	directory := t.TempDir()
	const entry = "console entry"
	if err := os.WriteFile(filepath.Join(directory, "index.html"), []byte(entry), 0600); err != nil {
		t.Fatal(err)
	}
	handler, err := openConsole(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(handler.close)
	for _, route := range routes {
		path := string(route[1])
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || response.Body.String() != entry || response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s: got %d and %q", path, response.Code, response.Body.String())
		}
	}
	for _, path := range []string{"/unknown", "/site-conflicts/unknown", "/egress-health/unknown"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("%s: got %d, expected 404", path, response.Code)
		}
	}
}
