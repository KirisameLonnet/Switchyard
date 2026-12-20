package backup

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestShippedTemplateMatchesConfig keeps the packaged template parseable by
// the job: an unknown or misspelled field would otherwise only fail on the
// first scheduled run in production.
func TestShippedTemplateMatchesConfig(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "native", "etc", "switchyard", "backup.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var config Config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatalf("shipped template does not match the job configuration: %v", err)
	}
	if err := config.validate(); err != nil {
		t.Fatalf("shipped template is not a valid configuration: %v", err)
	}
	if config.Remote == nil || config.MetricsTextfile == "" {
		t.Fatal("shipped template must show off-site copy and metric output")
	}
}

func TestOpenWrtLocalBackupTemplateMatchesConfig(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "openwrt", "examples", "backup-local.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var config Config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatalf("local OpenWrt backup template does not match config: %v", err)
	}
	if err := config.validate(); err != nil {
		t.Fatalf("local OpenWrt backup template is invalid: %v", err)
	}
	if config.Remote != nil || config.Directory != "/srv/switchyard/backup/etcd" {
		t.Fatalf("local OpenWrt backup template must stay local and persistent: %+v", config)
	}
}
