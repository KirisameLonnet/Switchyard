package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const consoleCSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'"
const maxConsoleEntryBytes = 256 << 10

type consoleHandler struct {
	root *os.Root
}

func openConsole(directory string) (*consoleHandler, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errors.New("console requires an absolute webRoot")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errors.New("cannot open console webRoot")
	}
	if _, err := readConsoleEntry(root); err != nil {
		root.Close()
		return nil, err
	}
	return &consoleHandler{root: root}, nil
}

func readConsoleEntry(root *os.Root) ([]byte, error) {
	info, err := root.Stat("index.html")
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxConsoleEntryBytes {
		return nil, errors.New("console entry is unavailable")
	}
	index, err := root.Open("index.html")
	if err != nil {
		return nil, errors.New("console entry is unavailable")
	}
	defer index.Close()
	entry, err := io.ReadAll(io.LimitReader(index, maxConsoleEntryBytes+1))
	if err != nil || len(entry) == 0 || len(entry) > maxConsoleEntryBytes {
		return nil, errors.New("console entry is unavailable")
	}
	return entry, nil
}

func (h *consoleHandler) close() { _ = h.root.Close() }

func (h *consoleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Security-Policy", consoleCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	switch r.URL.Path {
	case "/", "/login", "/subjects", "/nodes", "/policies", "/installations", "/objects", "/egresses", "/egress-health", "/audit", "/site-conflicts", "/site-conflicts/detail", "/settings":
		w.Header().Set("Cache-Control", "no-store")
		entry, err := readConsoleEntry(h.root)
		if err != nil {
			http.Error(w, "console temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(entry))
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if !fs.ValidPath(name) || strings.Contains(name, "/") || strings.HasPrefix(name, ".") {
		http.NotFound(w, r)
		return
	}
	switch {
	case path.Ext(name) == ".js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case path.Ext(name) == ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case name == "manifest.webmanifest":
		w.Header().Set("Content-Type", "application/manifest+json")
	case name == "app-icon-192.png" || name == "app-icon-512.png":
		w.Header().Set("Content-Type", "image/png")
	default:
		http.NotFound(w, r)
		return
	}
	file, err := h.root.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16<<20 {
		http.NotFound(w, r)
		return
	}
	// Umi may emit stable asset names. Revalidate them across releases.
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, name, info.ModTime(), file)
}
