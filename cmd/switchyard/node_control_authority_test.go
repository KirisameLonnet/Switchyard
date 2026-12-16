package main

import (
	"errors"
	"path/filepath"
	"testing"

	"switchyard/internal/agent"
)

func TestControlSwitchMovesActiveAuthorityWithAddress(t *testing.T) {
	registry, err := agent.OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"auth-a", "auth-b"}, "auth-a")
	if err != nil {
		t.Fatal(err)
	}
	s := newNodeControlSwitch([]string{"10.20.0.1:443", "10.20.1.1:443"}, nil, 0, 0)
	s.bindAuthorities([]string{"auth-a", "auth-b"}, registry)
	s.notify("10.20.0.1:443", "10.20.1.1:443", "failover")
	if registry.Active() != "auth-b" {
		t.Fatalf("active authority %q after failover", registry.Active())
	}
	if err := registry.Admit("auth-a", "e", 1); !errors.Is(err, agent.ErrAuthorityNotActive) {
		t.Fatalf("old authority admitted after failover: %v", err)
	}
	s.notify("10.20.1.1:443", "10.20.0.1:443", "failback")
	if registry.Active() != "auth-a" {
		t.Fatalf("active authority %q after failback", registry.Active())
	}
	if _, err := openNodeAuthorityRegistry(nodeReceiptEndpoint{AuthorityIDs: []string{"a"}, AuthorityRegistry: "/x"}, 2); err == nil {
		t.Fatal("authority list shorter than address list accepted")
	}
}
