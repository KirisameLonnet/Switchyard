// Package commitpolicy evaluates an offline exact-grant model for commit-intent.
// It does not authenticate, authorize a write, or mint verified evidence.
package commitpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"switchyard/internal/domain"
)

const (
	OperationCommitIntent  = "commit-intent"
	SnapshotSchema         = "switchyard.commit-grants.v1"
	MutationSnapshotSchema = "switchyard.commit-grants.v2"
	MaxGrants              = 256
	maxIDBytes             = 256
	maxConcurrent          = 16
	maxEvaluation          = 250 * time.Millisecond
	maxPreparation         = 3 * time.Second
)

var ErrInvalidSnapshot = errors.New("invalid commit policy snapshot")

// This fixed model is not the product's RBAC model. No caller-provided Rego,
// network, clock, randomness or other dynamic builtins are exposed.
const module = `package switchyard.commit_intent
import rego.v1

default allow := false
allow if {
 input.tenant == input.snapshot_tenant
 input.operation == "commit-intent"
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

// Grant is an asserted exact grant within the snapshot tenant, not a credential.
type Grant struct {
	Actor     string `json:"actor"`
	Resource  string `json:"resource"`
	Operation string `json:"operation"`
}

// Snapshot is caller-provided data. Complete, Version and all grants are
// assertions, not evidence of authority, provenance, freshness or revocation.
// The caller must not mutate Grants while New or SnapshotDigest reads it.
type Snapshot struct {
	Schema   string  `json:"schema"`
	Tenant   string  `json:"tenant"`
	Version  string  `json:"version"`
	Complete bool    `json:"complete"`
	Grants   []Grant `json:"grants"`
}

// Request binds one actor/resource/operation to the exact version and
// canonical snapshot and policy digests. Actor is not authenticated here.
type Request struct {
	Tenant, Actor, Resource, Operation            string
	SnapshotVersion, SnapshotDigest, PolicyDigest string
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

func validID(value string) bool {
	if len(value) == 0 || len(value) > maxIDBytes || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	return !strings.ContainsFunc(value, unicode.IsControl)
}

func canonical(snapshot Snapshot) (Snapshot, error) {
	if policyModule(snapshot.Schema) == "" || !validID(snapshot.Tenant) || !validID(snapshot.Version) || !snapshot.Complete || len(snapshot.Grants) > MaxGrants {
		return Snapshot{}, ErrInvalidSnapshot
	}
	snapshot.Grants = append([]Grant{}, snapshot.Grants...)
	for _, grant := range snapshot.Grants {
		if !validID(grant.Actor) || !validID(grant.Resource) || !knownMutation(grant.Operation) || snapshot.Schema == SnapshotSchema && grant.Operation != OperationCommitIntent {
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

func digest(snapshot Snapshot) string {
	data, _ := json.Marshal(snapshot)
	h := sha256.New()
	_, _ = h.Write([]byte("switchyard.commit-policy-snapshot.v1\x00"))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// PolicyDigest identifies the immutable embedded Rego source; it is not an
// approval, authorization or provenance claim.
func PolicyDigest() string { return PolicyDigestForSchema(SnapshotSchema) }

func knownMutation(operation string) bool {
	switch operation {
	case OperationCommitIntent, domain.AuthOperationInventoryConfirm, domain.AuthOperationInventoryRegisterClient,
		domain.AuthOperationNodeEnrollment, domain.AuthOperationTenantManage, domain.AuthOperationInventoryRenameSubject:
		return true
	default:
		return false
	}
}

// SupportsOperation reports whether the exact-grant model can represent the operation.
func SupportsOperation(operation string) bool { return knownMutation(operation) }

func policyModule(schema string) string {
	switch schema {
	case SnapshotSchema:
		return module
	case MutationSnapshotSchema:
		return strings.Replace(module, " input.operation == \"commit-intent\"\n", "", 1)
	default:
		return ""
	}
}

// V1 bytes and model digest remain unchanged for existing stored snapshots.
// V2 explicitly adds separately granted control-plane mutations.
func PolicyDigestForSchema(schema string) string {
	source := policyModule(schema)
	if source == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(source))
	return hex.EncodeToString(sum[:])
}

func SchemaForGrants(grants []Grant) string {
	for _, grant := range grants {
		if grant.Operation != OperationCommitIntent {
			return MutationSnapshotSchema
		}
	}
	return SnapshotSchema
}

func (e *Evaluator) PolicyDigest() string {
	if e == nil {
		return ""
	}
	return PolicyDigestForSchema(e.snapshot.Schema)
}

// SnapshotDigest hashes the canonical bounded model. A digest computed from
// untrusted input does not authenticate that input or establish completeness.
func SnapshotDigest(snapshot Snapshot) (string, error) {
	snapshot, err := canonical(snapshot)
	if err != nil {
		return "", err
	}
	return digest(snapshot), nil
}

// New prepares a fixed offline evaluator. expectedDigest is an independent
// caller-supplied expected value, but this function cannot establish its trust.
// Allow must not be used as Verified evidence or bypass the active atomic
// authorization fence, identity authentication or restore-safe trust root.
func New(ctx context.Context, snapshot Snapshot, expectedDigest string) (*Evaluator, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalidSnapshot
	}
	copySnapshot, err := canonical(snapshot)
	if err != nil || digest(copySnapshot) != expectedDigest {
		return nil, ErrInvalidSnapshot
	}
	bounded, cancel := context.WithTimeout(ctx, maxPreparation)
	defer cancel()
	query, err := rego.New(rego.Query("data.switchyard.commit_intent.allow"), rego.Module("commit.rego", policyModule(copySnapshot.Schema)), rego.Capabilities(safeCapabilities())).PrepareForEval(bounded)
	if err != nil || bounded.Err() != nil {
		return nil, ErrInvalidSnapshot
	}
	return &Evaluator{snapshot: copySnapshot, digest: expectedDigest, query: query, slots: make(chan struct{}, maxConcurrent)}, nil
}

func safeCapabilities() *ast.Capabilities {
	capabilities := ast.CapabilitiesForThisVersion()
	filtered := capabilities.Builtins[:0]
	for _, builtin := range capabilities.Builtins {
		if builtin.Name == "eq" || builtin.Name == "equal" || builtin.Name == "internal.member_2" {
			filtered = append(filtered, builtin)
		}
	}
	capabilities.Builtins = filtered
	capabilities.AllowNet = []string{}
	return capabilities
}

// Evaluate returns Unknown for invalid scope, version/digest mismatch,
// cancellation, overload or indeterminate evaluation. Deny means only that
// this caller-asserted complete snapshot has no exact grant. Allow is merely
// a model result; it is not production authorization or Verified evidence.
func (e *Evaluator) Evaluate(ctx context.Context, request Request) Decision {
	if e == nil || e.slots == nil || ctx == nil || ctx.Err() != nil || !validID(request.Tenant) || !validID(request.Actor) || !validID(request.Resource) || !knownMutation(request.Operation) || request.Tenant != e.snapshot.Tenant || request.SnapshotVersion != e.snapshot.Version || request.SnapshotDigest != e.digest || request.PolicyDigest != e.PolicyDigest() {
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
	result, err := e.query.Eval(bounded, rego.EvalInput(input{Tenant: request.Tenant, SnapshotTenant: e.snapshot.Tenant, Actor: request.Actor, Resource: request.Resource, Operation: request.Operation, Grants: e.snapshot.Grants}))
	if err != nil || bounded.Err() != nil {
		return Unknown
	}
	return interpret(result)
}

func interpret(result rego.ResultSet) Decision {
	if len(result) != 1 || len(result[0].Bindings) != 0 || len(result[0].Expressions) != 1 || result[0].Expressions[0] == nil {
		return Unknown
	}
	value, ok := result[0].Expressions[0].Value.(bool)
	if !ok {
		return Unknown
	}
	if value {
		return Allow
	}
	return Deny
}
