//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRoutedNodeConfigRequiresPrivateUnlinkedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.json")
	var result nodeRoutedPreparationConfig
	if err := os.WriteFile(path, []byte(`{"nftPath":"/usr/bin/nft","returnTable":254}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !readRoutedNodeConfig(path, &result) || result.NFTPath != "/usr/bin/nft" || result.ReturnTable != 254 {
		t.Fatal("the owner could not load the private configuration")
	}
	link := filepath.Join(dir, "other.json")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if readRoutedNodeConfig(path, &result) || readRoutedNodeConfig(link, &result) {
		t.Fatal("accepted a multiply linked privileged configuration")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if readRoutedNodeConfig(path, &result) {
		t.Fatal("accepted a publicly readable privileged configuration")
	}
}
