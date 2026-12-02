//go:build linux || freebsd

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeImportReadRequiresRegularFileAndRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "native.conf")
	const content = "config rule 'native'"
	if err := os.WriteFile(real, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := readNativeImportDocument(real)
	if err != nil || string(raw) != content {
		t.Fatalf("failed to read the native source: %v", err)
	}
	link := filepath.Join(dir, "alternative.conf")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readNativeImportDocument(link); err == nil {
		t.Fatal("fixed-file implementation followed a symlink")
	}
	if _, err := readNativeImportDocument(dir); err == nil {
		t.Fatal("non-file object accepted")
	}
	after, err := os.ReadFile(real)
	if err != nil || string(after) != content {
		t.Fatalf("inspection changed native bytes: %v", err)
	}
}
