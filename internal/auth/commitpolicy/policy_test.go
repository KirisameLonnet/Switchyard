package commitpolicy

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
	"switchyard/internal/controller"
)

func fixture(t *testing.T) (*Evaluator, Snapshot, Request) {
	t.Helper()
	snapshot := Snapshot{Schema: SnapshotSchema, Tenant: "tenant-a", Version: "revision-1", Complete: true, Grants: []Grant{{Actor: "actor-a", Resource: "policy-a", Operation: OperationCommitIntent}, {Actor: "actor-b", Resource: "policy-b", Operation: OperationCommitIntent}}}
	digest, err := SnapshotDigest(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := New(context.Background(), snapshot, digest)
	if err != nil {
		t.Fatal(err)
	}
	return evaluator, snapshot, Request{Tenant: snapshot.Tenant, Actor: "actor-a", Resource: "policy-a", Operation: OperationCommitIntent, SnapshotVersion: snapshot.Version, SnapshotDigest: digest, PolicyDigest: PolicyDigest()}
}

func TestExactCommitScopeAndBinding(t *testing.T) {
	if OperationCommitIntent != controller.CommitIntentOperation {
		t.Fatal("operation does not match controller")
	}
	e, _, base := fixture(t)
	for _, tc := range []struct {
		name   string
		change func(*Request)
		want   Decision
	}{
		{"exact", func(*Request) {}, Allow},
		{"wrong actor", func(r *Request) { r.Actor = "actor-b" }, Deny},
		{"wrong resource", func(r *Request) { r.Resource = "policy-b" }, Deny},
		{"unknown actor", func(r *Request) { r.Actor = "absent" }, Deny},
		{"cross tenant", func(r *Request) { r.Tenant = "tenant-b" }, Unknown},
		{"read operation", func(r *Request) { r.Operation = "inventory.get-subject" }, Unknown},
		{"version", func(r *Request) { r.SnapshotVersion = "revision-2" }, Unknown},
		{"snapshot hash", func(r *Request) { r.SnapshotDigest = strings.Repeat("0", 64) }, Unknown},
		{"policy hash", func(r *Request) { r.PolicyDigest = strings.Repeat("0", 64) }, Unknown},
		{"invalid actor", func(r *Request) { r.Actor = "bad\nactor" }, Unknown},
		{"invalid UTF8", func(r *Request) { r.Resource = "\xff" }, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			tc.change(&request)
			if got := e.Evaluate(context.Background(), request); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e.Evaluate(ctx, base) != Unknown {
		t.Fatal("cancelled request allowed")
	}
	var nilEvaluator *Evaluator
	if nilEvaluator.Evaluate(context.Background(), base) != Unknown {
		t.Fatal("nil evaluator allowed")
	}
}

func TestCanonicalSnapshotRejectsAmbiguityAndAliases(t *testing.T) {
	e, s, r := fixture(t)
	reversed := s
	reversed.Grants = []Grant{s.Grants[1], s.Grants[0]}
	d, err := SnapshotDigest(reversed)
	if err != nil || d != r.SnapshotDigest {
		t.Fatal("grant order changed digest")
	}
	otherVersion := s
	otherVersion.Version = "revision-2"
	versionDigest, err := SnapshotDigest(otherVersion)
	if err != nil || versionDigest == r.SnapshotDigest {
		t.Fatal("snapshot version was not bound into digest")
	}
	s.Grants[0].Actor = "mutated"
	if e.Evaluate(context.Background(), r) != Allow {
		t.Fatal("evaluator retained caller slice")
	}
	if _, err := New(context.Background(), s, r.SnapshotDigest); err != ErrInvalidSnapshot {
		t.Fatal("mismatched snapshot accepted")
	}
	for _, mutate := range []func(*Snapshot){
		func(s *Snapshot) { s.Schema = "other" }, func(s *Snapshot) { s.Complete = false }, func(s *Snapshot) { s.Version = "" },
		func(s *Snapshot) { s.Grants = append(s.Grants, s.Grants[0]) }, func(s *Snapshot) { s.Grants[0].Operation = "inventory.get-subject" },
		func(s *Snapshot) { s.Grants[0].Actor = " x" }, func(s *Snapshot) { s.Grants = make([]Grant, MaxGrants+1) },
	} {
		_, snapshot, _ := fixture(t)
		mutate(&snapshot)
		if _, err := SnapshotDigest(snapshot); err != ErrInvalidSnapshot {
			t.Fatal("invalid snapshot accepted")
		}
	}
	_, snapshot, _ := fixture(t)
	snapshot.Grants = nil
	d1, err := SnapshotDigest(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Grants = []Grant{}
	d2, err := SnapshotDigest(snapshot)
	if err != nil || d1 != d2 {
		t.Fatal("empty grants not canonical")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = New(ctx, snapshot, d1); err != ErrInvalidSnapshot {
		t.Fatal("cancelled preparation accepted")
	}
}

func TestMalformedOPAResultAndCapabilitiesFailClosed(t *testing.T) {
	for _, value := range []rego.ResultSet{nil, {{}}, {{Expressions: []*rego.ExpressionValue{nil}}}, {{Expressions: []*rego.ExpressionValue{{Value: "true"}}}}, {{Expressions: []*rego.ExpressionValue{{Value: true}, {Value: false}}}}, {{Expressions: []*rego.ExpressionValue{{Value: true}}}, {Expressions: []*rego.ExpressionValue{{Value: true}}}}} {
		if interpret(value) != Unknown {
			t.Fatal("ambiguous OPA result accepted")
		}
	}
	for _, body := range []string{`package test
import rego.v1
allow if { http.send({"method":"GET","url":"http://127.0.0.1/"}) }`, `package test
import rego.v1
allow if { time.now_ns() > 0 }`} {
		if _, err := rego.New(rego.Query("data.test.allow"), rego.Module("test.rego", body), rego.Capabilities(safeCapabilities())).PrepareForEval(context.Background()); err == nil {
			t.Fatal("unsafe builtin accepted")
		}
	}
}

func TestConcurrentEvaluationAndCapacity(t *testing.T) {
	e, _, request := fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if e.Evaluate(context.Background(), request) != Allow {
					t.Error("concurrent decision changed")
					return
				}
			}
		}()
	}
	wg.Wait()
	for i := 0; i < maxConcurrent; i++ {
		e.slots <- struct{}{}
	}
	if e.Evaluate(context.Background(), request) != Unknown {
		t.Fatal("overload must be unknown")
	}
	for i := 0; i < maxConcurrent; i++ {
		<-e.slots
	}
}
