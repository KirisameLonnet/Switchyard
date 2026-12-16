package agent

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestAuthorityRegistryHandoverAndFailback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	r, err := OpenAuthorityRegistry(path, []string{"a", "b"}, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Admit("a", "a-e1", 5); err != nil {
		t.Fatal(err)
	}
	if err := r.Admit("a", "a-e1", 5); err != nil {
		t.Fatalf("replay of the accepted position refused: %v", err)
	}
	if err := r.Admit("a", "other", 5); !errors.Is(err, ErrAuthorityRollback) {
		t.Fatalf("same generation, different epoch admitted: %v", err)
	}
	if err := r.Admit("a", "a-e0", 4); !errors.Is(err, ErrAuthorityRollback) {
		t.Fatalf("older generation admitted: %v", err)
	}
	if err := r.Admit("b", "b-e1", 1); !errors.Is(err, ErrAuthorityNotActive) {
		t.Fatalf("inactive authority admitted: %v", err)
	}
	if err := r.Admit("x", "x-e1", 9); !errors.Is(err, ErrAuthorityUnknown) {
		t.Fatalf("unknown authority admitted: %v", err)
	}
	if err := r.SetActive("x"); !errors.Is(err, ErrAuthorityUnknown) {
		t.Fatalf("unknown authority activated: %v", err)
	}

	// Failover: the peer starts at its own, lower generation; the old one is
	// no longer accepted.
	if err := r.SetActive("b"); err != nil {
		t.Fatal(err)
	}
	if err := r.Admit("b", "b-e1", 1); err != nil {
		t.Fatalf("peer artifact refused after handover: %v", err)
	}
	if err := r.Admit("a", "a-e1", 6); !errors.Is(err, ErrAuthorityNotActive) {
		t.Fatalf("retired control plane still accepted: %v", err)
	}
	if err := r.Admit("b", "b-e0", 0); !errors.Is(err, ErrAuthorityRollback) {
		t.Fatalf("peer rollback admitted: %v", err)
	}

	// Failback, across a restart: marks survive, A's newer artifacts are
	// accepted, A's older ones are not, and B's mark was not lowered.
	r, err = OpenAuthorityRegistry(path, []string{"a", "b"}, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Admit("a", "a-e1", 5); err != nil {
		t.Fatalf("accepted position lost across restart: %v", err)
	}
	if err := r.Admit("a", "a-e0", 4); !errors.Is(err, ErrAuthorityRollback) {
		t.Fatalf("old artifact accepted after failback: %v", err)
	}
	if err := r.Admit("a", "a-e2", 7); err != nil {
		t.Fatalf("new artifact refused after failback: %v", err)
	}
	if err := r.SetActive("b"); err != nil {
		t.Fatal(err)
	}
	if err := r.Admit("b", "b-e1", 0); !errors.Is(err, ErrAuthorityRollback) {
		t.Fatalf("peer mark lowered by failback: %v", err)
	}
}

func TestAuthorityRegistryRefusesNarrowedTrust(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	r, err := OpenAuthorityRegistry(path, []string{"a", "b"}, "b")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Admit("b", "e", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAuthorityRegistry(path, []string{"a"}, "a"); !errors.Is(err, ErrAuthorityRegistry) {
		t.Fatalf("trust narrowed under recorded state: %v", err)
	}
	if _, err := OpenAuthorityRegistry("relative", []string{"a"}, "a"); err == nil {
		t.Fatal("relative path accepted")
	}
}
