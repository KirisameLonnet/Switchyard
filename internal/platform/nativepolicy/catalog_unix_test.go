//go:build linux || freebsd

package nativepolicy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeSourceReaderRejectsSymlinksAndWritableFiles(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("policy data"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := readSourceFile(regular); err != nil || string(data) != "policy data" {
		t.Fatalf("regular file could not be read: %v", err)
	}
	link := filepath.Join(dir, "link")
	linkedDir := filepath.Join(dir, "directory-link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, linkedDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, filepath.Join(linkedDir, "regular")} {
		if _, err := readSourceFile(path); !errors.Is(err, ErrSourceUnavailable) {
			t.Fatalf("read followed a symlink: %v", err)
		}
	}
	if err := os.Chmod(regular, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := readSourceFile(regular); !errors.Is(err, ErrSourceUnavailable) {
		t.Fatalf("group-writable file was accepted: %v", err)
	}
	if _, err := readSource(Source(regular), "bird-static.v1"); !errors.Is(err, ErrSourceUnavailable) {
		t.Fatalf("unknown source could nominate a local file: %v", err)
	}
}
