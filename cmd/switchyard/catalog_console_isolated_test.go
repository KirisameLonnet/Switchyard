//go:build switchyard_isolated_test

package main

import (
	"context"
	"os"
	"testing"
	"time"
)

func catalogConsoleFixture() bool { return os.Getenv("SWITCHYARD_CATALOG_CONSOLE") == "1" }
func waitCatalogConsole(t *testing.T, ctx context.Context) {
	t.Helper()
	writeServeTestFile(t, "/tmp/console-ready", []byte("ready\n"))
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for {
		if data, _ := os.ReadFile("/tmp/console-done"); string(data) == "verified\n" {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("catalog browser workflow did not finish")
		case <-ticker.C:
		}
	}
}
