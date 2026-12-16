package main

import (
	"io"
	"strings"
	"testing"
)

func TestSiteTrustCommandRejectsMalformedUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--config", "/x"},
		{"--config", "/x", "bogus"},
		{"--config", "/x", "put", "--site", "b"},
		{"--config", "/x", "list", "extra"},
	} {
		if err := runSiteTrust(args, io.Discard); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Fatalf("%v: %v", args, err)
		}
	}
}
