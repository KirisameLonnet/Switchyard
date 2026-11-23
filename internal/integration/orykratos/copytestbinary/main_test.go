//go:build switchyard_isolated_test

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRejectInvalidSourceAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "bad")
	if err := os.WriteFile(regular, []byte("not the pinned binary"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(dir, "parent")
	if err := os.Symlink(dir, parent); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"relative", regular, link, filepath.Join(parent, "bad"), dir} {
		dst := filepath.Join(dir, "destination")
		if err := copyBinary(source, dst); err == nil {
			t.Fatal("invalid source accepted")
		}
		if _, err := os.Lstat(dst); !os.IsNotExist(err) {
			t.Fatal("invalid source created destination")
		}
	}
}
func TestPinnedBinaryCopyIsExclusive(t *testing.T) {
	source := os.Getenv("SWITCHYARD_ETCD_TEST_BINARY")
	if source == "" {
		t.Skip("requires explicitly supplied pinned etcd")
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "etcd")
	if err := copyBinary(source, dst); err != nil {
		t.Fatal("pinned test binary rejected")
	}
	info, err := os.Stat(dst)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatal("copy unavailable")
	}
	if err := copyBinary(source, dst); err == nil {
		t.Fatal("existing destination overwritten")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dst, link); err != nil {
		t.Fatal(err)
	}
	if err := copyBinary(source, link); err == nil {
		t.Fatal("destination symlink accepted")
	}
}
