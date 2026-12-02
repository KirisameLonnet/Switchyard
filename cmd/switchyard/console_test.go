package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
