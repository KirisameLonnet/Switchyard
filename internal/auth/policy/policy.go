// Package policy evaluates a restricted, explicit read-grant fixture using
// OPA. It is not a product role policy or an authorization trust authority.
package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"switchyard/internal/domain"
)

const (
	OperationInventoryRead = domain.AuthOperationInventoryRead
	MaxGrants              = 512
	maxIDBytes             = 256
	maxConcurrent          = 16
	maxEvaluation          = 250 * time.Millisecond
	maxPreparation         = 3 * time.Second
)

var ErrInvalidSnapshot = errors.New("invalid authorization snapshot")

// This fixed rule is a generic exact-grant model, not the project's production
// RBAC model. No user-supplied Rego or builtins can be added through this API.
const module = `package switchyard.read
import rego.v1

default allow := false
allow if {
 input.tenant == input.snapshot_tenant
 some grant in input.grants
 grant.actor == input.actor
 grant.resource == input.resource
 grant.operation == input.operation
}`

type Decision string

const (
	Allow   Decision = "allow"
	Deny    Decision = "deny"
	Unknown Decision = "unknown"
)

// Grant is a scoped read grant in a single-tenant trusted snapshot. It is not
// a credential; the caller must independently establish its authenticity.
type Grant struct {
	Actor     string `json:"actor"`
	Resource  string `json:"resource"`
	Operation string `json:"operation"`
}

// Snapshot must come from trusted authenticated, authoritative data. Complete
// is the caller's assertion that all grants for its tenant are included; this
// package verifies neither the assertion nor freshness, revocation or provenance.
// Do not concurrently mutate Grants while calling SnapshotDigest or New.
type Snapshot struct {
	Tenant   string  `json:"tenant"`
	Version  string  `json:"version"`
	Complete bool    `json:"complete"`
	Grants   []Grant `json:"grants"`
}

// Request identifies the authenticated actor and exact data snapshot to use.
// Passing an actor name is not authentication. Each read operation needs its
// own exact grant. This evaluator cannot grant write operations.
type Request struct {
	Tenant, Actor, Resource, Operation string
	SnapshotVersion, SnapshotDigest    string
	PolicyDigest                       string
}

type input struct {
	Tenant         string  `json:"tenant"`
	SnapshotTenant string  `json:"snapshot_tenant"`
	Actor          string  `json:"actor"`
	Resource       string  `json:"resource"`
	Operation      string  `json:"operation"`
	Grants         []Grant `json:"grants"`
}

type Evaluator struct {
	snapshot Snapshot
	digest   string
	query    rego.PreparedEvalQuery
	slots    chan struct{}
}

func validID(s string) bool {
	if len(s) == 0 || len(s) > maxIDBytes || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
func canonical(snapshot Snapshot) (Snapshot, error) {
	if !validID(snapshot.Tenant) || !validID(snapshot.Version) || !snapshot.Complete || len(snapshot.Grants) > MaxGrants {
		return Snapshot{}, ErrInvalidSnapshot
	}
	snapshot.Grants = append([]Grant{}, snapshot.Grants...)
	for _, g := range snapshot.Grants {
		if !validID(g.Actor) || !validID(g.Resource) || !readOperation(g.Operation) {
			return Snapshot{}, ErrInvalidSnapshot
		}
	}
	sort.Slice(snapshot.Grants, func(i, j int) bool {
		a, b := snapshot.Grants[i], snapshot.Grants[j]
		if a.Actor != b.Actor {
			return a.Actor < b.Actor
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		return a.Operation < b.Operation
	})
	for i := 1; i < len(snapshot.Grants); i++ {
		if snapshot.Grants[i-1] == snapshot.Grants[i] {
			return Snapshot{}, ErrInvalidSnapshot
		}
	}
	return snapshot, nil
}

func readOperation(operation string) bool {
	switch operation {
	case domain.AuthOperationInventoryRead, domain.AuthOperationInventoryObservationRead, domain.AuthOperationInventoryNodeList, domain.AuthOperationInventoryInterfaceList, domain.AuthOperationInventorySubjectList, domain.AuthOperationInventoryEgressList, domain.AuthOperationInventoryClientList, domain.AuthOperationIntentRead, domain.AuthOperationWorkRead, domain.AuthOperationArtifactRead, domain.AuthOperationWorkList, domain.AuthOperationAuditList, domain.AuthOperationAuditGet:
		return true
	default:
		return false
	}
}

// SupportsOperation reports whether the exact-grant model can represent the operation.
func SupportsOperation(operation string) bool { return readOperation(operation) }
func digest(snapshot Snapshot) string {
	b, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PolicyDigest identifies the fixed Rego source; it is not proof of approval.
func PolicyDigest() string {
	sum := sha256.Sum256([]byte(module))
	return hex.EncodeToString(sum[:])
}

// SnapshotDigest computes the canonical SHA-256 for an explicitly supplied
// snapshot; it provides integrity checking, not trust or source authentication.
func SnapshotDigest(snapshot Snapshot) (string, error) {
	snapshot, err := canonical(snapshot)
	if err != nil {
		return "", err
	}
	return digest(snapshot), nil
}

// New creates a bounded offline evaluator for one immutable tenant snapshot.
// expectedDigest must be taken from a trusted source; self-consistent supplied
// data alone cannot establish provenance, freshness or authorization. The
// embedded Rego only models exact grants and MUST NOT be used to mint a write
// grant or bypass the product's authorization fence. It is not production RBAC.
func New(ctx context.Context, snapshot Snapshot, expectedDigest string) (*Evaluator, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalidSnapshot
	}
	copySnapshot, err := canonical(snapshot)
	if err != nil || digest(copySnapshot) != expectedDigest {
		return nil, ErrInvalidSnapshot
	}
	capabilities := safeCapabilities()
	compileCtx, cancel := context.WithTimeout(ctx, maxPreparation)
	defer cancel()
	prepared, err := rego.New(rego.Query("data.switchyard.read.allow"), rego.Module("read.rego", module), rego.Capabilities(capabilities)).PrepareForEval(compileCtx)
	if err != nil || compileCtx.Err() != nil {
		return nil, ErrInvalidSnapshot
	}
	return &Evaluator{snapshot: copySnapshot, digest: expectedDigest, query: prepared, slots: make(chan struct{}, maxConcurrent)}, nil
}

func safeCapabilities() *ast.Capabilities {
	capabilities := ast.CapabilitiesForThisVersion()
	// Equality and iteration are the only builtins needed by this fixed rule.
	// In particular http.send, time, random and external lookups are absent.
	filtered := capabilities.Builtins[:0]
	for _, b := range capabilities.Builtins {
		if b.Name == "eq" || b.Name == "equal" || b.Name == "internal.member_2" {
			filtered = append(filtered, b)
		}
	}
	capabilities.Builtins = filtered
	capabilities.AllowNet = []string{}
	return capabilities
}

// Evaluate returns Unknown for invalid, mismatched, canceled, overloaded or
// indeterminate requests. Deny only means this asserted complete snapshot has
// no exact read grant. Neither outcome verifies identity, current authority,
// source data, or revocation. Callers must enforce those boundaries separately.
func (e *Evaluator) Evaluate(ctx context.Context, req Request) Decision {
	if e == nil || e.slots == nil || ctx == nil || ctx.Err() != nil || !validID(req.Tenant) || !validID(req.Actor) || !validID(req.Resource) || !readOperation(req.Operation) || req.Tenant != e.snapshot.Tenant || req.SnapshotVersion != e.snapshot.Version || req.SnapshotDigest != e.digest || req.PolicyDigest != PolicyDigest() {
		return Unknown
	}
	select {
	case e.slots <- struct{}{}:
	default:
		return Unknown
	}
	defer func() { <-e.slots }()
	bounded, cancel := context.WithTimeout(ctx, maxEvaluation)
	defer cancel()
	result, err := e.query.Eval(bounded, rego.EvalInput(input{Tenant: req.Tenant, SnapshotTenant: e.snapshot.Tenant, Actor: req.Actor, Resource: req.Resource, Operation: req.Operation, Grants: e.snapshot.Grants}))
	if err != nil || bounded.Err() != nil {
		return Unknown
	}
	return interpret(result)
}
func interpret(result rego.ResultSet) Decision {
	if len(result) != 1 || len(result[0].Bindings) != 0 || len(result[0].Expressions) != 1 || result[0].Expressions[0] == nil {
		return Unknown
	}
	v, ok := result[0].Expressions[0].Value.(bool)
	if !ok {
		return Unknown
	}
	if v {
		return Allow
	}
	return Deny
}
