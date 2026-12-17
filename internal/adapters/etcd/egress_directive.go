package etcd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
}

// NewEgressSwitchDirectiveIssuer builds the authority. The key must be the
// control-plane signing key the node already trusts.
func NewEgressSwitchDirectiveIssuer(store *Store, key ed25519.PrivateKey) (*EgressSwitchDirectiveIssuer, error) {
	if store == nil || store.writer == nil || len(key) != ed25519.PrivateKeySize {
		return nil, domain.ErrEgressSwitchDirective
	}
	return &EgressSwitchDirectiveIssuer{store: store, key: slices.Clone(key), window: time.Hour, now: time.Now}, nil
}

// WithAuthorization registers the operator authorization callback. The callback
// proves the actor may change the group; without it every issue is refused.
func (i *EgressSwitchDirectiveIssuer) WithAuthorization(authorize func(context.Context, string, string) error) {
	i.authorize = authorize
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
	base := egressSwitchDirectivePrefix(root, scope) + component(planHash) + "/" + component(group)
	return base + "/version"
}

func egressSwitchDirectivePrefix(root string, scope domain.NodeRecoveryScope) string {
	return root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) +
		"/namespaces/" + component(scope.NamespaceID) + "/egress/directives/"
}

func egressSwitchDirectivePendingPrefix(root string, scope domain.NodeRecoveryScope, planHash string) string {
	return egressSwitchDirectivePrefix(root, scope) + "pending/" + component(planHash) + "/"
}

func egressSwitchDirectiveClaimKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return egressSwitchDirectivePendingPrefix(root, scope, planHash) + component(group)
}

func egressSwitchDirectiveReceiptPrefix(root string, scope domain.NodeRecoveryScope, planHash string) string {
	return egressSwitchDirectivePrefix(root, scope) + "receipt/" + component(planHash) + "/"
}

func egressSwitchDirectiveReceiptKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return egressSwitchDirectiveReceiptPrefix(root, scope, planHash) + component(group)
}

// Issue signs one directive, assigns a monotonically increasing version, and
// stores it for the node to claim. The version compare-and-swap makes two
// concurrent operators serialize: the loser sees a conflict instead of
// overwriting a newer choice.
func (i *EgressSwitchDirectiveIssuer) Issue(ctx context.Context, request EgressSwitchDirectiveRequest) (result domain.SignedEgressSwitchGroupDirective, issueErr error) {
	var empty domain.SignedEgressSwitchGroupDirective
	if i == nil || i.store == nil || ctx == nil {
		return empty, domain.ErrEgressSwitchDirective
	}
	scope := domain.NodeRecoveryScope{TenantID: request.TenantID, NodeID: request.NodeID, NamespaceID: request.NamespaceID}
	now := i.now().UTC()
	rejection := "invalid-directive"
	defer func() {
		if issueErr != domain.ErrEgressSwitchDirective && issueErr != ErrEgressSwitchDirectiveConflict {
			return
		}
		event := egressSwitchDirectiveAudit(request, now, domain.AuditRejected, rejection)
		if err := i.store.RecordAuditAttempt(ctx, event); err != nil {
			issueErr = errors.Join(issueErr, err)
		}
	}()
	if !validRoutedReceiptScope(scope) || !validEgressDirectiveID(request.ActorID) ||
		!validDigest(request.PlanHash) || !validEgressGroup(request.GroupID) ||
		!request.Directive.Valid() || !validEgressDirectiveID(request.OperationID) {
		return empty, domain.ErrEgressSwitchDirective
	}
	if request.Clear == (request.Pin != nil) {
		return empty, domain.ErrEgressSwitchDirective
	}
	if i.authorize == nil || i.authorize(ctx, request.ActorID, request.TenantID) != nil {
		rejection = "permission-denied"
		return empty, domain.ErrEgressSwitchDirective
	}
	// Only a node the authority has enrolled can receive a directive: another
	// node's scope must not be addressable through the request fields.
	if _, enrolled := i.store.writer.head.routedSigner(scope); !enrolled {
		return empty, domain.ErrEgressSwitchDirective
	}
	// The plan must be published to this node, and the group must exist with
	// the named candidate, so a directive can never address another plan.
	conditions, err := i.store.checkEgressSwitchDirectiveTarget(ctx, scope, request)
	if err != nil {
		return empty, err
	}
	versionKey := egressSwitchDirectiveKey(i.store.root, scope, request.PlanHash, request.GroupID)
	claimed, err := i.store.txn(ctx).Then(clientv3.OpGet(versionKey)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(claimed.Responses, 1)
	if err != nil {
		return empty, err
	}
	version, err := nextEgressSwitchDirectiveVersion(rows[0], request.Version)
	if err != nil {
		rejection = "version-conflict"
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
	event := egressSwitchDirectiveAudit(request, now, domain.AuditCommitted, "")
	if !event.Valid() {
		return empty, domain.ErrEgressSwitchDirective
	}
	auditJSON, err := json.Marshal(event)
	if err != nil {
		return empty, err
	}
	auditKey := auditResourcePrefix(i.store.root, scope.TenantID, scope.NodeID) + event.ID
	projectionKey := auditProjectionKey(i.store.root, scope.TenantID, event.ID)
	conditions = append(conditions, recordCondition(versionKey, rows[0]),
		clientv3.Compare(clientv3.Version(auditKey), "=", 0),
		clientv3.Compare(clientv3.Version(projectionKey), "=", 0),
	)
	committed, err := i.store.txn(ctx).If(conditions...).Then(
		clientv3.OpPut(versionKey, versionValue),
		clientv3.OpPut(claimKey, string(raw)),
		clientv3.OpPut(auditKey, string(auditJSON)),
		clientv3.OpPut(projectionKey, string(auditJSON)),
	).Commit()
	if err != nil {
		return empty, err
	}
	if !committed.Succeeded {
		rejection = "issue-conflict"
		return empty, ErrEgressSwitchDirectiveConflict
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
			return 0, err
		}
		current = parsed
	}
	// A supplied version is a reservation that must still advance; a stale or
	// repeated value is a conflict rather than a silent bump, so an operator
	// never believes a replaced directive took effect.
	if current == math.MaxUint64 || requested != 0 && requested <= current {
		return 0, ErrEgressSwitchDirectiveConflict
	}
	next := current + 1
	if requested > next {
		next = requested
	}
	return next, nil
}

// Invalid identifiers still get an auditable rejection. A digest represents
// an unusable identifier without storing the rejected text in an audit path.
func directiveAuditID(value string) string {
	if validEgressDirectiveID(value) {
		return value
	}
	return "invalid-" + sha256Hex([]byte(value))
}

func egressSwitchDirectiveAudit(request EgressSwitchDirectiveRequest, now time.Time,
	result domain.AuditResult, fault string,
) domain.AuditEvent {
	requestJSON, _ := json.Marshal(request)
	digest := sha256Hex(requestJSON)
	node := directiveAuditID(request.NodeID)
	event := domain.AuditEvent{
		TenantID: directiveAuditID(request.TenantID), ResourceID: node, NodeID: node,
		ActorID: directiveAuditID(request.ActorID), RequestID: directiveAuditID(request.OperationID),
		RequestDigest: digest, CandidateDigest: digest, Mutation: domain.AuditEgressDirective,
		Result: result, OccurredAt: now.Format(time.RFC3339Nano),
	}
	if result == domain.AuditRejected {
		event.Fault = &domain.AuditFault{Code: fault}
		event.ID = domain.AuditAttemptID(event)
	} else {
		event.ID = domain.AuditOperationID(event)
	}
	return event
}

func (i *EgressSwitchDirectiveIssuer) authoritySigner(scope domain.NodeRecoveryScope) domain.NodeRecoverySigner {
	return domain.NodeRecoverySigner{Scope: scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(i.key.Public().(ed25519.PublicKey))}
}

// ClaimEgressSwitchDirective returns the lowest-version pending directive
// for the node's installed plan. A receipt removes its directive from this
// prefix in the same transaction that records the receipt.
func (i *EgressSwitchDirectiveIssuer) ClaimEgressSwitchDirective(ctx context.Context,
	scope domain.NodeRecoveryScope, planHash string,
) (domain.SignedEgressSwitchGroupDirective, bool, error) {
	var first domain.SignedEgressSwitchGroupDirective
	if i == nil || i.store == nil || ctx == nil || !validRoutedReceiptScope(scope) || !validDigest(planHash) {
		return first, false, domain.ErrEgressSwitchDirective
	}
	prefix := egressSwitchDirectivePendingPrefix(i.store.root, scope, planHash)
	reply, err := i.store.txn(ctx).Then(clientv3.OpGet(prefix, clientv3.WithPrefix())).Commit()
	if err != nil {
		return first, false, err
	}
	now := i.now()
	authority := i.authoritySigner(scope)
	for _, row := range reply.Responses[0].GetResponseRange().Kvs {
		var signed domain.SignedEgressSwitchGroupDirective
		if !canonicalEgressSwitchRecord(row.Value, &signed) || signed.Directive.PlanHash != planHash ||
			signed.Directive.RecoveryScope() != scope || string(row.Key) != prefix+component(signed.Directive.GroupID) ||
			signed.Verify(authority) != nil {
			return domain.SignedEgressSwitchGroupDirective{}, false, errors.New("invalid pending egress switch directive")
		}
		if signed.Directive.ValidAt(now) && (first.Directive.Version == 0 || signed.Directive.Version < first.Directive.Version) {
			first = signed
		}
	}
	return first, first.Directive.Version != 0, nil
}

// RecordEgressSwitchDirective verifies both signers and atomically replaces
// the group's previous receipt and consumes this exact pending directive.
func (i *EgressSwitchDirectiveIssuer) RecordEgressSwitchDirective(ctx context.Context,
	scope domain.NodeRecoveryScope, signed domain.SignedEgressSwitchGroupDirective, receipt []byte,
) error {
	if i == nil || i.store == nil || ctx == nil {
		return ErrWriterClosed
	}
	d := signed.Directive
	nodeSigner, enrolled := i.store.writer.head.routedSigner(scope)
	var proof domain.SignedEgressSwitchDirectiveReceipt
	if !enrolled || d.RecoveryScope() != scope || signed.Verify(i.authoritySigner(scope)) != nil ||
		!canonicalEgressSwitchRecord(receipt, &proof) || proof.Verify(d, nodeSigner) != nil {
		return domain.ErrEgressSwitchDirective
	}
	pending := egressSwitchDirectiveClaimKey(i.store.root, scope, d.PlanHash, d.GroupID)
	key := egressSwitchDirectiveReceiptKey(i.store.root, scope, d.PlanHash, d.GroupID)
	directiveJSON, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	reply, err := i.store.txn(ctx).Then(clientv3.OpGet(pending)).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return err
	}
	if rows[0] == nil || !bytes.Equal(rows[0].Value, directiveJSON) {
		return domain.ErrEgressSwitchDirective
	}
	if proof.Receipt.Result == domain.EgressSwitchDirectiveStale {
		return i.reissueStaleDirective(ctx, scope, signed, proof.Receipt.AcceptedVersion, rows[0])
	}
	committed, err := i.store.txn(ctx).If(recordCondition(pending, rows[0])).Then(
		clientv3.OpPut(key, string(receipt)), clientv3.OpDelete(pending),
	).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return errEgressSwitchUnavailable
	}
	return nil
}

// validRoutedReceiptScope and validEgressGroup mirror the domain rules so a
// hostile request cannot address another node or a malformed group.
func validRoutedReceiptScope(scope domain.NodeRecoveryScope) bool {
	return validEgressDirectiveID(scope.TenantID) && validEgressDirectiveID(scope.NodeID) &&
		validEgressDirectiveID(scope.NamespaceID)
}

func validEgressDirectiveID(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value &&
		utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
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

// checkEgressSwitchDirectiveTarget pins the current publication for signing.
func (s *Store) checkEgressSwitchDirectiveTarget(ctx context.Context, scope domain.NodeRecoveryScope,
	request EgressSwitchDirectiveRequest,
) ([]clientv3.Cmp, error) {
	var planHash string
	var program domain.LinuxRoutedProgram
	var conditions []clientv3.Cmp
	if s.egressPlan != nil {
		var err error
		planHash, program, err = s.egressPlan(ctx, scope)
		if err != nil {
			return nil, err
		}
	} else {
		key, _ := routedKeys(s.root, scope.TenantID, scope.NodeID, scope.NamespaceID, "")
		reply, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
		if err != nil {
			return nil, err
		}
		rows, err := transactionReads(reply.Responses, 1)
		if err != nil {
			return nil, err
		}
		if rows[0] == nil {
			return nil, domain.ErrEgressSwitchDirective
		}
		current, ok := decodeRoutedRecord(rows[0], scope.TenantID, scope.NodeID, scope.NamespaceID)
		if !ok {
			return nil, errEgressSwitchUnavailable
		}
		planHash, program = current.Permit.PlanHash, current.Artifact.Plan.Program
		conditions = append(conditions, recordCondition(key, rows[0]))
	}
	if request.PlanHash != planHash {
		return nil, domain.ErrEgressSwitchDirective
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, request.GroupID)
	if !ok || !request.Clear && (request.Pin == nil || !request.Pin.ValidFor(request.GroupID, request.PlanHash, len(group.Candidates))) {
		return nil, domain.ErrEgressSwitchDirective
	}
	// A ceiling must name a candidate of this exact group: a removed candidate is
	// refused, not stored and silently ignored.
	if ceiling := request.Directive.Ceiling; ceiling != nil && !ceiling.ValidFor(len(group.Candidates)) {
		return nil, domain.ErrEgressSwitchDirective
	}
	return conditions, nil
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// reissueStaleDirective handles a node's "version too old" receipt. The node is
// the serialization point across sites: it already accepted accepted >= the
// directive's version, possibly from the peer site whose counter this site
// cannot see. The version counter moves past the node's version and, while the
// command is still within its validity window, the same command is signed
// again at the next version so the lagging site's operator intent is not lost.
// An expired command is released instead, leaving only the advanced counter.
// The pending row is compare-and-swapped, so a concurrent issue wins cleanly.
func (i *EgressSwitchDirectiveIssuer) reissueStaleDirective(ctx context.Context, scope domain.NodeRecoveryScope,
	signed domain.SignedEgressSwitchGroupDirective, accepted uint64, pending *mvccpb.KeyValue,
) error {
	d := signed.Directive
	if accepted < d.Version || accepted == math.MaxUint64 {
		return domain.ErrEgressSwitchDirective
	}
	versionKey := egressSwitchDirectiveKey(i.store.root, scope, d.PlanHash, d.GroupID)
	claimKey := egressSwitchDirectiveClaimKey(i.store.root, scope, d.PlanHash, d.GroupID)
	reply, err := i.store.txn(ctx).Then(clientv3.OpGet(versionKey)).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return err
	}
	var current uint64
	if rows[0] != nil {
		if current, err = strconv.ParseUint(string(rows[0].Value), 10, 64); err != nil {
			return err
		}
	}
	next := max(current, accepted)
	operations := []clientv3.Op{}
	if d.ValidAt(i.now()) {
		next++
		d.Version = next
		resigned, err := domain.SignEgressSwitchGroupDirective(d, i.key)
		if err != nil {
			return domain.ErrEgressSwitchDirective
		}
		raw, err := json.Marshal(resigned)
		if err != nil {
			return domain.ErrEgressSwitchDirective
		}
		operations = append(operations, clientv3.OpPut(claimKey, string(raw)))
	} else {
		operations = append(operations, clientv3.OpDelete(claimKey))
	}
	operations = append(operations, clientv3.OpPut(versionKey, strconv.FormatUint(next, 10)))
	committed, err := i.store.txn(ctx).If(recordCondition(claimKey, pending), recordCondition(versionKey, rows[0])).Then(operations...).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return errEgressSwitchUnavailable
	}
	return nil
}
