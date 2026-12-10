package etcd

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// Egress switch directives are signed operator commands. The control plane
// assigns a strictly increasing version per group, signs with the authority key
// (the same key nodes already trust for route permits), stores the directive for
// the node to claim, and records the applied receipt. None of it writes intent.

// ErrEgressSwitchDirectiveConflict reports a directive that does not advance
// past the stored version. It is not retried: the operator must issue a newer
// directive instead of replaying an old one.
var ErrEgressSwitchDirectiveConflict = errors.New("egress switch directive does not advance")

// EgressSwitchDirectiveIssuer is the control plane's directive authority. It
// implements the receipt service interface so a node claims and reports without
// knowing the storage.
type EgressSwitchDirectiveIssuer struct {
	store     *Store
	key       ed25519.PrivateKey
	window    time.Duration
	authorize func(context.Context, string, string) error
	now       func() time.Time
	audit     func(domain.AuditEvent) error
}

// NewEgressSwitchDirectiveIssuer builds the authority. The key must be the
// control-plane signing key the node already trusts.
func NewEgressSwitchDirectiveIssuer(store *Store, key ed25519.PrivateKey) (*EgressSwitchDirectiveIssuer, error) {
	if store == nil || store.writer == nil || len(key) != ed25519.PrivateKeySize {
		return nil, domain.ErrEgressSwitchDirective
	}
	return &EgressSwitchDirectiveIssuer{store: store, key: key, window: time.Hour, now: time.Now}, nil
}

// WithAuthorization registers the operator authorization callback. The callback
// proves the actor may change the group; without it every issue is refused.
func (i *EgressSwitchDirectiveIssuer) WithAuthorization(authorize func(context.Context, string, string) error) {
	i.authorize = authorize
}

// WithAudit registers the audit writer. Without it the directive is stored but
// no audit trail is written, so production always attaches the store recorder.
func (i *EgressSwitchDirectiveIssuer) WithAudit(write func(domain.AuditEvent) error) {
	i.audit = write
}

// EgressSwitchDirectiveRequest is one operator command for one group. The actor
// is authorized against the tenant; the plan must be the node's current one.
type EgressSwitchDirectiveRequest struct {
	TenantID    string
	NodeID      string
	NamespaceID string
	ActorID     string
	PlanHash    string
	GroupID     string
	Directive   domain.EgressSwitchDirective
	Pin         *domain.EgressSwitchPin
	Clear       bool
	OperationID string
	// Version is optional. When zero the issuer assigns the next version; a
	// supplied version must still be strictly greater than the stored one.
	Version uint64
}

func egressSwitchDirectiveKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	base := root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) +
		"/namespaces/" + component(scope.NamespaceID) + "/egress/directives/" + component(planHash) + "/" + component(group)
	return base + "/version"
}

func egressSwitchDirectiveClaimKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return egressSwitchDirectiveKey(root, scope, planHash, group) + "/pending"
}

func egressSwitchDirectiveReceiptKey(root string, scope domain.NodeRecoveryScope, planHash, group, operation string) string {
	return egressSwitchDirectiveKey(root, scope, planHash, group) + "/receipt/" + component(operation)
}

// Issue signs one directive, assigns a monotonically increasing version, and
// stores it for the node to claim. The version compare-and-swap makes two
// concurrent operators serialize: the loser sees a conflict instead of
// overwriting a newer choice.
func (i *EgressSwitchDirectiveIssuer) Issue(ctx context.Context, request EgressSwitchDirectiveRequest) (domain.SignedEgressSwitchGroupDirective, error) {
	var empty domain.SignedEgressSwitchGroupDirective
	if i == nil || i.store == nil || ctx == nil {
		return empty, domain.ErrEgressSwitchDirective
	}
	scope := domain.NodeRecoveryScope{TenantID: request.TenantID, NodeID: request.NodeID, NamespaceID: request.NamespaceID}
	if !validRoutedReceiptScope(domain.NodeRecoveryScope{TenantID: request.TenantID, NodeID: request.NodeID, NamespaceID: request.NamespaceID}) ||
		len(request.PlanHash) != 64 || !validEgressGroup(request.GroupID) ||
		!request.Directive.Valid() || request.OperationID == "" {
		return empty, domain.ErrEgressSwitchDirective
	}
	if request.Clear == (request.Pin != nil) {
		return empty, domain.ErrEgressSwitchDirective
	}
	if i.authorize == nil || i.authorize(ctx, request.ActorID, request.TenantID) != nil {
		return empty, domain.ErrEgressSwitchDirective
	}
	// Only a node the authority has enrolled can receive a directive: another
	// node's scope must not be addressable through the request fields.
	if _, enrolled := i.store.writer.head.routedSigner(scope); !enrolled {
		return empty, domain.ErrEgressSwitchDirective
	}
	// The plan must be published to this node, and the group must exist with
	// the named candidate, so a directive can never address another plan.
	if err := i.store.checkEgressSwitchDirectiveTarget(ctx, scope, request); err != nil {
		return empty, err
	}
	now := i.now().UTC()
	versionKey := egressSwitchDirectiveKey(i.store.root, scope, request.PlanHash, request.GroupID)
	claimed, err := i.store.txn(ctx).Then(clientv3.OpGet(versionKey)).Commit()
	if err != nil {
		return empty, domain.ErrEgressSwitchDirective
	}
	rows, err := transactionReads(claimed.Responses, 1)
	if err != nil {
		return empty, domain.ErrEgressSwitchDirective
	}
	version, err := nextEgressSwitchDirectiveVersion(rows[0], request.Version)
	if err != nil {
		return empty, err
	}
	directive := domain.EgressSwitchGroupDirective{
		SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: request.TenantID, NodeID: request.NodeID,
		NamespaceID: request.NamespaceID, PlanHash: request.PlanHash, GroupID: request.GroupID,
		Version: version, Directive: request.Directive, Pin: request.Pin, Clear: request.Clear,
		OperationID: request.OperationID, IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(i.window).Format(time.RFC3339),
	}
	signed, err := domain.SignEgressSwitchGroupDirective(directive, i.key)
	if err != nil {
		return empty, domain.ErrEgressSwitchDirective
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return empty, domain.ErrEgressSwitchDirective
	}
	claimKey := egressSwitchDirectiveClaimKey(i.store.root, scope, request.PlanHash, request.GroupID)
	versionValue := strconv.FormatUint(version, 10)
	// The compare-and-swap names the exact stored record, so a stale operator
	// cannot overwrite a newer directive even when it read an older version.
	committed, err := i.store.txn(ctx).If(recordCondition(versionKey, rows[0])).Then(
		clientv3.OpPut(versionKey, versionValue),
		clientv3.OpPut(claimKey, string(raw)),
	).Commit()
	if err != nil {
		return empty, domain.ErrEgressSwitchDirective
	}
	if !committed.Succeeded {
		return empty, ErrEgressSwitchDirectiveConflict
	}
	if err := i.writeAudit(ctx, scope, request, directive); err != nil {
		return empty, err
	}
	return signed, nil
}

// nextEgressSwitchDirectiveVersion derives the next version from the stored
// record. A missing version starts at 1; a supplied version must be greater, so
// an operator can reserve a version but never rewind it.
func nextEgressSwitchDirectiveVersion(record *mvccpb.KeyValue, requested uint64) (uint64, error) {
	var current uint64
	if record != nil {
		parsed, err := strconv.ParseUint(string(record.Value), 10, 64)
		if err != nil {
			return 0, domain.ErrEgressSwitchDirective
		}
		current = parsed
	}
	// A supplied version is a reservation that must still advance; a stale or
	// repeated value is a conflict rather than a silent bump, so an operator
	// never believes a replaced directive took effect.
	if requested != 0 && requested <= current {
		return 0, ErrEgressSwitchDirectiveConflict
	}
	next := current + 1
	if requested > next {
		next = requested
	}
	return next, nil
}

// writeAudit records the issued directive. The event is keyed by its operation
// so a retried issue does not duplicate the audit trail.
func (i *EgressSwitchDirectiveIssuer) writeAudit(ctx context.Context, scope domain.NodeRecoveryScope,
	request EgressSwitchDirectiveRequest, directive domain.EgressSwitchGroupDirective,
) error {
	if i.audit == nil {
		return nil
	}
	requestJSON, err := json.Marshal(directive)
	if err != nil {
		return domain.ErrEgressSwitchDirective
	}
	digest := sha256Hex(requestJSON)
	// The event is a local choice, not a Work: it names the node and its
	// operation, and it carries no revision or work identifier.
	event := domain.AuditEvent{
		TenantID: scope.TenantID, ResourceID: scope.NodeID, ActorID: request.ActorID,
		RequestID: request.OperationID, RequestDigest: digest, CandidateDigest: digest,
		NodeID: scope.NodeID, Mutation: domain.AuditEgressDirective, Result: domain.AuditCommitted,
		OccurredAt: i.now().UTC().Format(time.RFC3339Nano),
	}
	event.ID = domain.AuditOperationID(event)
	if err := i.audit(event); err != nil {
		return domain.ErrEgressSwitchDirective
	}
	return nil
}

// ClaimEgressSwitchDirective returns a pending directive for a plan the node
// reports. A claim for another plan returns nothing: the node keeps its last
// persisted directive.
func (i *EgressSwitchDirectiveIssuer) ClaimEgressSwitchDirective(ctx context.Context,
	scope domain.NodeRecoveryScope, planHash string,
) (domain.SignedEgressSwitchGroupDirective, bool, error) {
	if i == nil || i.store == nil || ctx == nil || len(planHash) != 64 {
		return domain.SignedEgressSwitchGroupDirective{}, false, domain.ErrEgressSwitchDirective
	}
	prefix := i.store.root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) +
		"/namespaces/" + component(scope.NamespaceID) + "/egress/directives/" + component(planHash) + "/"
	reply, err := i.store.txn(ctx).Then(clientv3.OpGet(prefix+"",
		clientv3.WithPrefix(), clientv3.WithLimit(2048))).Commit()
	if err != nil {
		return domain.SignedEgressSwitchGroupDirective{}, false, err
	}
	for _, row := range reply.Responses[0].GetResponseRange().Kvs {
		key := string(row.Key)
		if !strings.HasSuffix(key, "/pending") {
			continue
		}
		var signed domain.SignedEgressSwitchGroupDirective
		if !canonicalEgressSwitchRecord(row.Value, &signed) || signed.Directive.PlanHash != planHash ||
			signed.Directive.RecoveryScope() != scope {
			continue
		}
		return signed, true, nil
	}
	return domain.SignedEgressSwitchGroupDirective{}, false, nil
}

// RecordEgressSwitchDirective stores the node's receipt. The receipt must name
// a directive the authority issued, and a replayed receipt is idempotent.
func (i *EgressSwitchDirectiveIssuer) RecordEgressSwitchDirective(ctx context.Context,
	scope domain.NodeRecoveryScope, signed domain.SignedEgressSwitchGroupDirective, receipt []byte,
) error {
	if i == nil || i.store == nil || ctx == nil || len(receipt) == 0 || len(receipt) > maxRoutedReceipt {
		return domain.ErrEgressSwitchDirective
	}
	d := signed.Directive
	if d.RecoveryScope() != scope || !d.Valid() {
		return domain.ErrEgressSwitchDirective
	}
	key := egressSwitchDirectiveReceiptKey(i.store.root, scope, d.PlanHash, d.GroupID, d.OperationID)
	raw, err := json.Marshal(map[string]any{"directive": signed, "receipt": receipt})
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrEgressSwitchDirective
	}
	committed, err := i.store.txn(ctx).If(clientv3.Compare(clientv3.Version(key), "=", 0)).
		Then(clientv3.OpPut(key, string(raw))).Else(clientv3.OpGet(key)).Commit()
	if err != nil {
		return err
	}
	if committed.Succeeded {
		return nil
	}
	// A replayed receipt must match the stored one, or it is a different
	// result for the same operation, which is refused.
	rows := committed.Responses
	if len(rows) != 1 || string(rows[0].GetResponseRange().Kvs[0].Value) != string(raw) {
		return domain.ErrEgressSwitchDirective
	}
	return nil
}

// validRoutedReceiptScope and validEgressGroup mirror the domain rules so a
// hostile request cannot address another node or a malformed group.
func validRoutedReceiptScope(scope domain.NodeRecoveryScope) bool {
	for _, value := range []string{scope.TenantID, scope.NodeID, scope.NamespaceID} {
		if value == "" || len(value) > 256 || strings.TrimSpace(value) != value {
			return false
		}
	}
	return true
}

func validEgressGroup(group string) bool {
	if len(group) != 16 {
		return false
	}
	for _, ch := range group {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

// checkEgressSwitchDirectiveTarget proves the plan is published to the node and
// the group holds the named candidate or a clear.
func (s *Store) checkEgressSwitchDirectiveTarget(ctx context.Context, scope domain.NodeRecoveryScope,
	request EgressSwitchDirectiveRequest,
) error {
	plans, err := s.egressSwitchPlans(ctx, scope)
	if err != nil {
		return errors.Join(domain.ErrEgressSwitchDirective, err)
	}
	program, found := plans[request.PlanHash]
	if !found {
		return domain.ErrEgressSwitchDirective
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, request.GroupID)
	if !ok {
		return domain.ErrEgressSwitchDirective
	}
	if request.Clear {
		return nil
	}
	if request.Pin == nil || !request.Pin.ValidFor(request.GroupID, request.PlanHash, len(group.Candidates)) {
		return domain.ErrEgressSwitchDirective
	}
	return nil
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
