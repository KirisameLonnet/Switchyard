package policy

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
)

func fixture(t *testing.T) (*Evaluator, Snapshot, Request) {
	t.Helper()
	s := Snapshot{Tenant: "tenant-a", Version: "revision-1", Complete: true, Grants: []Grant{{Actor: "user-a", Resource: "subject-1", Operation: OperationInventoryRead}, {Actor: "user-b", Resource: "subject-2", Operation: OperationInventoryRead}}}
	d, err := SnapshotDigest(s)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(context.Background(), s, d)
	if err != nil {
		t.Fatalf("OPA preparation: %v", err)
	}
	return e, s, Request{Tenant: s.Tenant, Actor: "user-a", Resource: "subject-1", Operation: OperationInventoryRead, SnapshotVersion: s.Version, SnapshotDigest: d, PolicyDigest: PolicyDigest()}
}
func TestOPAExactScopedRead(t *testing.T) {
	e, _, r := fixture(t)
	tests := []struct {
		name   string
		change func(*Request)
		want   Decision
	}{
		{"allow", func(*Request) {}, Allow},
		{"other actor", func(r *Request) { r.Actor = "user-b" }, Deny},
		{"other resource", func(r *Request) { r.Resource = "subject-2" }, Deny},
		{"unknown actor", func(r *Request) { r.Actor = "absent" }, Deny},
		{"tenant", func(r *Request) { r.Tenant = "tenant-b" }, Unknown},
		{"operation", func(r *Request) { r.Operation = "commit-intent" }, Unknown},
		{"snapshot version", func(r *Request) { r.SnapshotVersion = "revision-2" }, Unknown},
		{"snapshot digest", func(r *Request) { r.SnapshotDigest = strings.Repeat("0", 64) }, Unknown},
		{"policy digest", func(r *Request) { r.PolicyDigest = strings.Repeat("0", 64) }, Unknown},
		{"empty actor", func(r *Request) { r.Actor = "" }, Unknown},
		{"invalid utf8", func(r *Request) { r.Resource = "\xff" }, Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := r
			tt.change(&r)
			if got := e.Evaluate(context.Background(), r); got != tt.want {
				t.Fatalf("got %s want %s", got, tt.want)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e.Evaluate(ctx, r) != Unknown {
		t.Fatal("canceled request allowed")
	}
	var nilEvaluator *Evaluator
	if nilEvaluator.Evaluate(context.Background(), r) != Unknown {
		t.Fatal("nil evaluator allowed")
	}
}
func TestOPASnapshotIntegrityAndIsolation(t *testing.T) {
	e, s, r := fixture(t)
	reverse := s
	reverse.Grants = []Grant{s.Grants[1], s.Grants[0]}
	d, err := SnapshotDigest(reverse)
	if err != nil || d != r.SnapshotDigest {
		t.Fatal("digest not canonical")
	}
	s.Grants[0].Actor = "changed"
	if got := e.Evaluate(context.Background(), r); got != Allow {
		t.Fatal("snapshot aliases input")
	}
	if _, err = New(context.Background(), s, r.SnapshotDigest); err != ErrInvalidSnapshot {
		t.Fatal("digest mismatch accepted")
	}
	cases := []func(*Snapshot){func(s *Snapshot) { s.Complete = false }, func(s *Snapshot) { s.Version = "" }, func(s *Snapshot) { s.Grants = append(s.Grants, s.Grants[0]) }, func(s *Snapshot) { s.Grants[0].Operation = "commit-intent" }, func(s *Snapshot) { s.Grants = make([]Grant, MaxGrants+1) }}
	for i, change := range cases {
		_, s, _ := fixture(t)
		change(&s)
		if _, err := SnapshotDigest(s); err != ErrInvalidSnapshot {
			t.Fatalf("invalid snapshot %d accepted", i)
		}
	}
}
func TestOPAUnknownOnMalformedResult(t *testing.T) {
	cases := []rego.ResultSet{nil, {{}}, {{Expressions: []*rego.ExpressionValue{nil}}}, {{Expressions: []*rego.ExpressionValue{{Value: "true"}}}}, {{Expressions: []*rego.ExpressionValue{{Value: true}, {Value: true}}}}, {{Expressions: []*rego.ExpressionValue{{Value: true}}}, {Expressions: []*rego.ExpressionValue{{Value: true}}}}}
	for _, value := range cases {
		if interpret(value) != Unknown {
			t.Fatalf("invalid result accepted: %+v", value)
		}
	}
	if interpret(rego.ResultSet{{Expressions: []*rego.ExpressionValue{{Value: true}}}}) != Allow || interpret(rego.ResultSet{{Expressions: []*rego.ExpressionValue{{Value: false}}}}) != Deny {
		t.Fatal("valid results not interpreted")
	}
}

func TestOPACapabilitiesRejectNetworkAndTime(t *testing.T) {
	for _, body := range []string{
		`package test
import rego.v1
allow if { http.send({"method": "GET", "url": "http://127.0.0.1/"}) }`,
		`package test
import rego.v1
allow if { time.now_ns() > 0 }`,
	} {
		_, err := rego.New(rego.Query("data.test.allow"), rego.Module("test.rego", body), rego.Capabilities(safeCapabilities())).PrepareForEval(context.Background())
		if err == nil {
			t.Fatal("unsafe builtin accepted")
		}
	}
}
func TestOPAConcurrentAndOverload(t *testing.T) {
	e, _, r := fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if got := e.Evaluate(context.Background(), r); got != Allow {
					t.Errorf("concurrent result %s", got)
					return
				}
			}
		}()
	}
	wg.Wait()
	for i := 0; i < maxConcurrent; i++ {
		e.slots <- struct{}{}
	}
	if e.Evaluate(context.Background(), r) != Unknown {
		t.Fatal("overloaded evaluator must fail closed")
	}
	for i := 0; i < maxConcurrent; i++ {
		<-e.slots
	}
}
