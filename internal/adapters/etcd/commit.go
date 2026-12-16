// Package etcd contains the etcd authority adapter for the control-plane
// service assembly.
package etcd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compileworker"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// ErrIndependentEpochRequired reports a constructor without a connected
// client or root. The epoch check itself is atomic: every read is linearizable
// and every write compares the fence and epoch preconditions in the same
// transaction. Non-rollbackability of the epoch is carried by the recovery
// protocol (maintenance-state issuance of a new epoch and per-node watermark
// verification), not by this key alone.
var ErrIndependentEpochRequired = errors.New("independent atomic epoch trust root is not implemented")

const maxIntentBytes = 512 * 1024

// Store implements the transaction protocol. Its fields are intentionally
// private: the service assembly supplies the connected client and root prefix.
type Store struct {
	client         *clientv3.Client
	root           string
	writer         *WriterFence
	releaseObjects releaseObjectStore
	compiler       compileworker.Executor
	enrollment     *enrolledPolicyExecutionFence
	timeouts       Timeouts
	// site is the identifier of this control-plane site. It is empty in a
	// single-site deployment, which keeps every key and identifier exactly as
	// before. When set, records that two sites may both write are keyed or
	// hashed with it, so the sites never produce the same identifier.
	site string
	// egressPlan resolves the plan published to a node for switch evidence;
	// egressPlans resolves the accepted plan window (current plus the most
	// recent ones). Both are nil in production, where the routed assignment is
	// read; a fixture substitutes either without publishing a whole assignment.
	egressPlan  func(context.Context, domain.NodeRecoveryScope) (string, domain.LinuxRoutedProgram, error)
	egressPlans func(context.Context, domain.NodeRecoveryScope) (map[string]domain.LinuxRoutedProgram, error)
}

var _ controller.CommitStore = (*Store)(nil)

// NewCommitStore builds the transaction store used by isolated fixtures.
// Runtime assembly uses NewFencedCommitStore with an independent authority.
func NewCommitStore(client *clientv3.Client, root string) (*Store, error) {
	if client == nil || root == "" {
		return nil, ErrIndependentEpochRequired
	}
	return &Store{client: client, root: root}, nil
}

// Close closes the underlying client connection. Subsequent operations
// fail fast; the store does not reconnect after this call.
func (s *Store) Close() error {
	return s.client.Close()
}

type currentRecord struct {
	Revision uint64 `json:"revision"`
	Digest   string `json:"content_digest"`
	WorkID   string `json:"work_id"`
}

// identityRecord is an immutable tombstone-like marker retained for the
// lifetime of a resource. It cannot prevent a privileged actor from deleting
// every record; recovery and access control must handle that boundary.
type identityRecord struct {
	TenantID    string `json:"tenant_id"`
	ResourceID  string `json:"resource_id"`
	FirstWorkID string `json:"first_work_id"`
}

type versionRecord struct {
	TenantID   string `json:"tenant_id"`
	ResourceID string `json:"resource_id"`
	Revision   uint64 `json:"revision"`
	Content    []byte `json:"content"`
	Digest     string `json:"content_digest"`
}

type idempotencyRecord struct {
	SchemaVersion uint64                  `json:"schema_version"`
	ResourceID    string                  `json:"resource_id"`
	RequestDigest string                  `json:"request_digest"`
	Result        controller.CommitResult `json:"result"`
}

// legacyIdempotencyRecord is the exact pre-resource-id layout written by the
// previous adapter. It is accepted only after immutable work/audit evidence
// recovers the original resource and the complete history is verified.
type legacyIdempotencyRecord struct {
	RequestDigest string                  `json:"request_digest"`
	Result        controller.CommitResult `json:"result"`
}

type workRecord struct {
	TenantID       string `json:"tenant_id"`
	ResourceID     string `json:"resource_id"`
	Revision       uint64 `json:"revision"`
	WorkID         string `json:"work_id"`
	PlanHash       string `json:"plan_hash,omitempty"`
	ArtifactDigest string `json:"artifact_digest,omitempty"`
}

type auditRecord struct {
	TenantID      string `json:"tenant_id"`
	ResourceID    string `json:"resource_id"`
	ActorID       string `json:"actor_id"`
	RequestID     string `json:"request_id"`
	RequestDigest string `json:"request_digest"`
	Revision      uint64 `json:"revision"`
	WorkID        string `json:"work_id"`
}

type commitKeys struct {
	fence, epoch, idem, current, identity string
	version, history, work, audit         string
	workIndex                             string
}

type observedRecord struct {
	key string
	kv  *mvccpb.KeyValue
}

type authoritySnapshot struct {
	current          currentRecord
	currentKV        *mvccpb.KeyValue
	idemKV           *mvccpb.KeyValue
	identityKV       *mvccpb.KeyValue
	replay           *controller.CommitResult
	replayDigest     string
	currentPublished bool
	references       []observedRecord
}

func component(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }

func keysFor(root string, request controller.AtomicCommit, next uint64, workID string) commitKeys {
	tenant := root + "/tenants/" + component(request.TenantID)
	resource := tenant + "/resources/" + component(request.ResourceID)
	revision := fmt.Sprintf("%020d", next)
	return commitKeys{
		fence: tenant + "/auth/fence", epoch: tenant + "/auth/epoch",
		idem: tenant + "/idempotency/" + component(request.IdempotencyKey), current: resource + "/current",
		identity: resource + "/identity", history: resource + "/versions/",
		version: resource + "/versions/" + revision,
		work:    tenant + "/work/" + component(workID), audit: tenant + "/audit/" + component(workID),
		workIndex: resource + "/work-index/" + revision,
	}
}

// LookupReplay performs no writes and does not interpret the current intent
// schema. The same active fence protects both absence and verified replay.
// A stored reference is validated against its original resource's complete
// history before either a result or digest conflict can be returned.
func (s *Store) LookupReplay(ctx context.Context, request controller.AtomicCommit) (controller.CommitResult, bool, error) {
	if s == nil || s.client == nil || s.root == "" {
		return controller.CommitResult{}, false, ErrIndependentEpochRequired
	}
	if err := validateRequest(request); err != nil {
		return controller.CommitResult{}, false, err
	}
	request.Content = append([]byte(nil), request.Content...)
	if digestRequest(request) != request.Digest {
		return controller.CommitResult{}, false, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, request, 0, s.workID(request.TenantID, request.IdempotencyKey))
	response, err := s.txn(ctx).If(s.authConditions(keys, request.AuthorizationFence)...).Then(
		clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(keys.idem),
	).Commit()
	if err != nil {
		return controller.CommitResult{}, false, publicationStorageFailure("read idempotency record", err)
	}
	if !response.Succeeded {
		return controller.CommitResult{}, false, controller.ErrAuthorizationChanged
	}
	reads, err := transactionReads(response.Responses, 3)
	if err != nil {
		return controller.CommitResult{}, false, controller.ErrOutcomeUnknown
	}
	if !validFence(reads[0], reads[1], request) {
		return controller.CommitResult{}, false, controller.ErrAuthorizationChanged
	}
	if reads[2] == nil {
		return controller.CommitResult{}, false, nil
	}
	state, err := s.readAuthoritySnapshot(ctx, request, keys, reads[2])
	if err != nil {
		return controller.CommitResult{}, false, err
	}
	if state.replay == nil {
		// A previously observed key disappeared; that is not a clean miss.
		return controller.CommitResult{}, false, controller.ErrOutcomeUnknown
	}
	return *state.replay, true, nil
}

// CommitIntent atomically checks the scoped active fence and epoch mirror,
// idempotency key and resource revision; then stores version, pointer, work,
// audit and exact replay result. The epoch check runs in the same
// transaction; the service assembly supplies the recovery protocol that makes
// the epoch non-rollbackable.
func (s *Store) CommitIntent(ctx context.Context, request controller.AtomicCommit) (controller.CommitResult, error) {
	return s.commitIntent(ctx, request, commitPolicy)
}

func (s *Store) CommitPreparedDNSIntent(ctx context.Context, request controller.AtomicCommit) (controller.CommitResult, error) {
	if request.PlanHash == "" {
		return controller.CommitResult{}, controller.ErrPlanConflict
	}
	return s.commitIntent(ctx, request, commitPolicy)
}

func (s *Store) CommitRoleBinding(ctx context.Context, request controller.AtomicCommit) (controller.CommitResult, error) {
	return s.commitIntent(ctx, request, commitRoleBinding)
}

func (s *Store) CommitObjectLibrary(ctx context.Context, request controller.AtomicCommit) (controller.CommitResult, error) {
	return s.commitIntent(ctx, request, commitObjectLibrary)
}

func (s *Store) CommitEgressTarget(ctx context.Context, request controller.AtomicCommit) (controller.CommitResult, error) {
	return s.commitIntent(ctx, request, commitEgressTarget)
}

type commitKind uint8

const (
	commitPolicy commitKind = iota
	commitRoleBinding
	commitObjectLibrary
	commitEgressTarget
)

func (s *Store) commitIntent(ctx context.Context, request controller.AtomicCommit, kind commitKind) (controller.CommitResult, error) {
	if s == nil || s.client == nil || s.root == "" {
		return controller.CommitResult{}, ErrIndependentEpochRequired
	}
	if err := validateRequest(request); err != nil {
		return controller.CommitResult{}, err
	}
	request.Content = append([]byte(nil), request.Content...)
	if digestRequest(request) != request.Digest {
		return controller.CommitResult{}, controller.ErrInvalidRequest
	}
	workID := s.workID(request.TenantID, request.IdempotencyKey)
	keys := keysFor(s.root, request, 0, workID)
	state, err := s.readAuthoritySnapshot(ctx, request, keys, nil)
	if err != nil {
		return controller.CommitResult{}, err
	}
	if state.replay != nil {
		return *state.replay, nil
	}
	if domain.IsRoleBindingResourceID(request.ResourceID) != (kind == commitRoleBinding) || domain.IsObjectLibraryResourceID(request.ResourceID) != (kind == commitObjectLibrary) || domain.IsEgressTargetResourceID(request.ResourceID) != (kind == commitEgressTarget) {
		return controller.CommitResult{}, controller.ErrInvalidRequest
	}
	current := state.current
	if !preconditionMatches(request, current) {
		return controller.CommitResult{}, controller.ErrRevisionConflict
	}
	if current.Revision == math.MaxUint64 {
		return controller.CommitResult{}, controller.ErrInvalidRequest
	}
	var packageGuards []clientv3.Cmp
	if kind == commitPolicy && s.writer != nil {
		packageGuards, err = s.policyPackagePublicationConditions(ctx, request)
		if err != nil {
			return controller.CommitResult{}, err
		}
	}
	next := current.Revision + 1
	keys = keysFor(s.root, request, next, workID)
	var release preparedRelease
	if kind == commitRoleBinding {
		release, err = s.prepareRoleBindingRelease(ctx, request, keys, next, workID)
	} else if kind == commitObjectLibrary {
		release, err = s.prepareObjectLibraryRelease(ctx, request, keys, next, workID)
	} else if kind == commitEgressTarget {
		release, err = s.prepareEgressTargetRelease(ctx, request, keys, next, workID)
	} else {
		release, err = s.prepareRelease(ctx, request, keys, next, workID, state.currentPublished)
	}
	if err != nil {
		if err == controller.ErrPlanConflict || err == controller.ErrPlanRejected || err == controller.ErrRevisionConflict {
			// Another replica may have committed the exact request after
			// our earlier read, before the compilation scope changed.
			prior, found, readErr := s.LookupReplay(ctx, request)
			if readErr != nil || found {
				return prior, readErr
			}
		}
		return controller.CommitResult{}, err
	}
	contentDigest := sha256.Sum256(request.Content)
	result := controller.CommitResult{Revision: next, WorkID: workID}
	work := workRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: next, WorkID: workID}
	if release.encoded != "" {
		work.PlanHash = release.record.PlanHash
		work.ArtifactDigest = release.artifactDigest
	}
	version := versionRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: next, Content: request.Content, Digest: hex.EncodeToString(contentDigest[:])}
	audit := auditRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID,
		RequestID: request.RequestID, RequestDigest: hex.EncodeToString(request.Digest[:]), Revision: next, WorkID: workID}
	values := []any{
		version,
		currentRecord{Revision: next, Digest: hex.EncodeToString(contentDigest[:]), WorkID: workID},
		idempotencyRecord{SchemaVersion: 1, ResourceID: request.ResourceID, RequestDigest: hex.EncodeToString(request.Digest[:]), Result: result},
		work,
		audit,
		identityRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, FirstWorkID: workID},
	}
	encoded := make([]string, len(values))
	for i, value := range values {
		b, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			return controller.CommitResult{}, controller.ErrInvalidRequest
		}
		encoded[i] = string(b)
	}
	conditions := append(s.authConditions(keys, request.AuthorizationFence),
		clientv3.Compare(clientv3.Version(keys.idem), "=", 0),
		clientv3.Compare(clientv3.Version(keys.version), "=", 0),
		clientv3.Compare(clientv3.Version(keys.workIndex), "=", 0),
		clientv3.Compare(clientv3.Version(keys.work), "=", 0),
		clientv3.Compare(clientv3.Version(keys.audit), "=", 0))
	conditions = append(conditions, packageGuards...)
	if state.currentKV == nil {
		conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.current), "=", 0), clientv3.Compare(clientv3.Version(keys.identity), "=", 0), clientv3.Compare(clientv3.Version(keys.history), "=", 0).WithPrefix())
	} else {
		conditions = append(conditions, clientv3.Compare(clientv3.ModRevision(keys.current), "=", state.currentKV.ModRevision), clientv3.Compare(clientv3.ModRevision(keys.identity), "=", state.identityKV.ModRevision))
	}
	for _, record := range state.references {
		conditions = append(conditions, recordCondition(record.key, record.kv))
	}
	puts := []clientv3.Op{
		clientv3.OpPut(keys.version, encoded[0]), clientv3.OpPut(keys.current, encoded[1]),
		clientv3.OpPut(keys.idem, encoded[2]), clientv3.OpPut(keys.work, encoded[3]), clientv3.OpPut(keys.audit, encoded[4]),
		clientv3.OpPut(keys.workIndex, workID),
	}
	if s.writer != nil {
		event := auditFromHistory(audit, work, version)
		event.Mutation = auditMutation(kind)
		event.Authorization = request.AuditAuthorization
		event.BaselineRevision = &current.Revision
		event.OccurredAt = time.Now().UTC().Format(time.RFC3339Nano)
		controller.PopulatePublicationAuditScope(&event, request.Content)
		project, marshalErr := json.Marshal(event)
		if marshalErr != nil || !event.Valid() {
			return controller.CommitResult{}, controller.ErrInvalidRequest
		}
		projectionKey := auditProjectionKey(s.root, event.TenantID, event.ID)
		conditions = append(conditions, clientv3.Compare(clientv3.Version(projectionKey), "=", 0))
		puts = append(puts, clientv3.OpPut(projectionKey, string(project)))
		conditions = append(conditions, release.conditions...)
		puts = append(puts, release.inputWrites...)
		conditions = append(conditions, clientv3.Compare(clientv3.Version(releaseKey(keys)), "=", 0))
		if release.encoded != "" {
			puts = append(puts, clientv3.OpPut(releaseKey(keys), release.encoded))
		}
	}
	if state.currentKV == nil {
		puts = append(puts, clientv3.OpPut(keys.identity, encoded[5]))
	}
	transaction, err := s.txn(ctx).If(uniqueDevicePolicyGuards(conditions)...).Then(puts...).Commit()
	if err != nil {
		return controller.CommitResult{}, publicationStorageFailure("commit publication transaction", err)
	}
	if transaction.Succeeded {
		return result, nil
	}
	// Re-read and validate in a fresh linearizable snapshot. Never issue
	// another write here: a concurrent same-key commit may already exist.
	state, err = s.readAuthoritySnapshot(ctx, request, keys, nil)
	if err != nil {
		return controller.CommitResult{}, err
	}
	if state.replay != nil {
		return *state.replay, nil
	}
	if !preconditionMatches(request, state.current) {
		return controller.CommitResult{}, controller.ErrRevisionConflict
	}
	if len(packageGuards) != 0 {
		if _, err := s.policyPackagePublicationConditions(ctx, request); err != nil {
			return controller.CommitResult{}, err
		}
	}
	// An unexpected existing version, work or audit key is a collision or
	// corrupted authority state, not a successful no-op or revision conflict.
	return controller.CommitResult{}, controller.PublicationOutcomeUnknown("transaction-compare-rejected", "the publication transaction rejected a comparison and read-back found no matching commit")
}

// readAuthoritySnapshot verifies the current pointer and any replay against
// their immutable version/work/audit records. Its second linearizable read
// compares the first read's authority, pointer and idempotency revisions.
// Concurrent changes are retried without writing; persistent churn is unknown.
func (s *Store) readAuthoritySnapshot(ctx context.Context, request controller.AtomicCommit, keys commitKeys, pinnedIdem *mvccpb.KeyValue) (authoritySnapshot, error) {
	return s.readAuthorityScope(ctx, request, keys, pinnedIdem, true)
}

// The no-replay path reads the same complete resource provenance without
// looking up a tenant-global idempotency key for a preview or policy read.
func (s *Store) readAuthorityScope(ctx context.Context, request controller.AtomicCommit, keys commitKeys, pinnedIdem *mvccpb.KeyValue, includeReplay bool) (authoritySnapshot, error) {
	resource := request.ResourceID
	for attempt := 0; attempt < 4; attempt++ {
		scopedRequest := request
		scopedRequest.ResourceID = resource
		keys = keysFor(s.root, scopedRequest, 0, s.workID(request.TenantID, request.IdempotencyKey))
		conditions := s.authConditions(keys, request.AuthorizationFence)
		if pinnedIdem != nil {
			conditions = append(conditions,
				clientv3.Compare(clientv3.CreateRevision(keys.idem), "=", pinnedIdem.CreateRevision),
				clientv3.Compare(clientv3.ModRevision(keys.idem), "=", pinnedIdem.ModRevision),
				clientv3.Compare(clientv3.Value(keys.idem), "=", string(pinnedIdem.Value)))
		}
		idempotencyRead := keys.idem
		if !includeReplay {
			idempotencyRead = keys.current
		}
		first, err := s.txn(ctx).If(conditions...).Then(
			clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(idempotencyRead), clientv3.OpGet(keys.current), clientv3.OpGet(keys.identity),
			clientv3.OpGet(keys.history, clientv3.WithPrefix(), clientv3.WithKeysOnly(), clientv3.WithLimit(1)),
		).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
		if err != nil {
			return authoritySnapshot{}, publicationStorageFailure("read publication authority", err)
		}
		if !first.Succeeded {
			failureReads, err := transactionReads(first.Responses, 2)
			if err != nil {
				return authoritySnapshot{}, controller.ErrOutcomeUnknown
			}
			if !validFence(failureReads[0], failureReads[1], request) {
				return authoritySnapshot{}, controller.ErrAuthorizationChanged
			}
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		reads, err := transactionReads(first.Responses, 6)
		if err != nil {
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		if !includeReplay {
			reads[2] = nil
		}
		if !validFence(reads[0], reads[1], request) {
			return authoritySnapshot{}, controller.ErrAuthorizationChanged
		}
		var replayRecord *idempotencyRecord
		if reads[2] != nil {
			record, err := parseReplay(reads[2], s.workID(request.TenantID, request.IdempotencyKey))
			if err != nil {
				return authoritySnapshot{}, err
			}
			if record.SchemaVersion == 0 {
				record.ResourceID, err = s.legacyResource(ctx, request, keys, reads[2], record)
				if err != nil {
					return authoritySnapshot{}, err
				}
			}
			if record.ResourceID != resource {
				// The tenant-scoped key may belong to another resource. Re-read
				// that original resource under the same current authorization
				// fence before returning a conflict; never expose its contents.
				resource = record.ResourceID
				continue
			}
			replayRecord = &record
		} else if resource != request.ResourceID {
			// A key disappeared between the lookup and the pivot. Never turn
			// that observation into a miss or start a new write.
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		state := authoritySnapshot{currentKV: reads[3], idemKV: reads[2], identityKV: reads[4]}
		if state.current, err = readCurrent(reads[3]); err != nil {
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		if replayRecord != nil {
			state.replay = &replayRecord.Result
			state.replayDigest = replayRecord.RequestDigest
			if state.currentKV == nil || replayRecord.Result.Revision > state.current.Revision {
				return authoritySnapshot{}, controller.ErrOutcomeUnknown
			}
			if replayRecord.Result.Revision == state.current.Revision && replayRecord.Result.WorkID != state.current.WorkID {
				return authoritySnapshot{}, controller.ErrOutcomeUnknown
			}
		}
		if state.currentKV == nil {
			if state.identityKV != nil || reads[5] != nil {
				return authoritySnapshot{}, controller.ErrOutcomeUnknown
			}
			return state, nil
		}
		if !immutableKV(state.identityKV) || reads[5] == nil {
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		var identity identityRecord
		if err := decode(state.identityKV.Value, &identity); err != nil || identity.TenantID != request.TenantID || identity.ResourceID != resource || !validWorkID(identity.FirstWorkID) {
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		if state.current.Revision == 1 && identity.FirstWorkID != state.current.WorkID {
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		currentKeys := keysFor(s.root, scopedRequest, state.current.Revision, state.current.WorkID)
		referenceKeys := historyKeys(currentKeys)
		firstIndex, replayIndex := 0, 0
		if state.current.Revision != 1 {
			firstKeys := keysFor(s.root, scopedRequest, 1, identity.FirstWorkID)
			firstIndex = len(referenceKeys)
			referenceKeys = append(referenceKeys, historyKeys(firstKeys)...)
		}
		if state.replay != nil && state.replay.Revision == 1 {
			replayIndex = firstIndex
			if state.replay.WorkID != identity.FirstWorkID {
				return authoritySnapshot{}, controller.ErrOutcomeUnknown
			}
		} else if state.replay != nil && state.replay.Revision != state.current.Revision {
			replayKeys := keysFor(s.root, scopedRequest, state.replay.Revision, state.replay.WorkID)
			replayIndex = len(referenceKeys)
			referenceKeys = append(referenceKeys, historyKeys(replayKeys)...)
		}
		conditions = append(s.authConditions(keys, request.AuthorizationFence), clientv3.Compare(clientv3.ModRevision(keys.current), "=", state.currentKV.ModRevision), clientv3.Compare(clientv3.ModRevision(keys.identity), "=", state.identityKV.ModRevision))
		if includeReplay && state.idemKV == nil {
			conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.idem), "=", 0))
		} else if includeReplay {
			conditions = append(conditions,
				clientv3.Compare(clientv3.CreateRevision(keys.idem), "=", state.idemKV.CreateRevision),
				clientv3.Compare(clientv3.ModRevision(keys.idem), "=", state.idemKV.ModRevision),
				clientv3.Compare(clientv3.Value(keys.idem), "=", string(state.idemKV.Value)))
		}
		ops := make([]clientv3.Op, 0, len(referenceKeys))
		for _, key := range referenceKeys {
			ops = append(ops, clientv3.OpGet(key))
		}
		refs, err := s.txn(ctx).If(conditions...).Then(ops...).Commit()
		if err != nil {
			return authoritySnapshot{}, publicationStorageFailure("read publication history", err)
		}
		if !refs.Succeeded {
			continue
		}
		records, err := transactionReads(refs.Responses, len(referenceKeys))
		if err != nil {
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		var expectedAudit string
		if state.replay != nil && state.replay.Revision == state.current.Revision {
			expectedAudit = state.replayDigest
		}
		if err := verifyHistory(records[:4], request.TenantID, resource, state.current.Revision, state.current.WorkID, state.current.Digest, expectedAudit); err != nil || state.currentKV.ModRevision != records[0].CreateRevision {
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		state.currentPublished = records[3] != nil
		if firstIndex != 0 {
			if err := verifyHistory(records[firstIndex:firstIndex+4], request.TenantID, resource, 1, identity.FirstWorkID, "", ""); err != nil {
				return authoritySnapshot{}, controller.ErrOutcomeUnknown
			}
		}
		if state.identityKV.CreateRevision != records[firstIndex].CreateRevision {
			return authoritySnapshot{}, controller.ErrOutcomeUnknown
		}
		if state.replay != nil {
			if err := verifyHistory(records[replayIndex:replayIndex+4], request.TenantID, resource, state.replay.Revision, state.replay.WorkID, "", state.replayDigest); err != nil || !immutableKV(state.idemKV) || state.idemKV.CreateRevision != records[replayIndex].CreateRevision {
				return authoritySnapshot{}, controller.ErrOutcomeUnknown
			}
			if state.replayDigest != hex.EncodeToString(request.Digest[:]) {
				return authoritySnapshot{}, controller.ErrIdempotencyConflict
			}
			if resource != request.ResourceID {
				// The digest includes the resource ID; equality here would be
				// inconsistent or a collision, never a valid replay.
				return authoritySnapshot{}, controller.ErrOutcomeUnknown
			}
		}
		var external bool
		for i := range records {
			state.references = append(state.references, observedRecord{key: referenceKeys[i], kv: records[i]})
			if i%4 == 3 && resource == request.ResourceID {
				fromObject, valid := s.verifyReleaseObject(ctx, records[i])
				if !valid {
					return authoritySnapshot{}, controller.ErrOutcomeUnknown
				}
				external = external || fromObject
			}
		}
		if external {
			for _, record := range state.references {
				conditions = append(conditions, recordCondition(record.key, record.kv))
			}
			if _, err := s.readAuthorizedWorkRanges(ctx, request, keys, conditions, nil); err != nil {
				return authoritySnapshot{}, err
			}
		}
		return state, nil
	}
	return authoritySnapshot{}, controller.ErrOutcomeUnknown
}

func historyKeys(keys commitKeys) []string {
	return []string{keys.version, keys.work, keys.audit, releaseKey(keys)}
}

func verifyHistory(records []*mvccpb.KeyValue, tenant, resource string, revision uint64, workID, expectedContentDigest, expectedRequestDigest string) error {
	if (len(records) != 3 && len(records) != 4) || !immutableKV(records[0]) || !immutableKV(records[1]) || !immutableKV(records[2]) || records[0].CreateRevision != records[1].CreateRevision || records[0].CreateRevision != records[2].CreateRevision {
		return errors.New("missing or changed immutable history")
	}
	var version versionRecord
	var work workRecord
	var audit auditRecord
	if decode(records[0].Value, &version) != nil || decode(records[1].Value, &work) != nil || decode(records[2].Value, &audit) != nil {
		return errors.New("invalid history record")
	}
	if version.TenantID != tenant || version.ResourceID != resource || version.Revision != revision || len(version.Content) == 0 || len(version.Content) > maxIntentBytes || !validDigest(version.Digest) {
		return errors.New("invalid intent version")
	}
	contentDigest := sha256.Sum256(version.Content)
	if version.Digest != hex.EncodeToString(contentDigest[:]) || expectedContentDigest != "" && version.Digest != expectedContentDigest {
		return errors.New("intent content digest mismatch")
	}
	if work.TenantID != tenant || work.ResourceID != resource || work.Revision != revision || work.WorkID != workID || !validWorkPlan(work) || audit.TenantID != tenant || audit.ResourceID != resource || audit.Revision != revision || audit.WorkID != workID || strings.TrimSpace(audit.ActorID) == "" || strings.TrimSpace(audit.RequestID) == "" || !validDigest(audit.RequestDigest) || expectedRequestDigest != "" && audit.RequestDigest != expectedRequestDigest {
		return errors.New("work or audit record mismatch")
	}
	if len(records) == 4 && !verifyWorkRelease(work, records[1], records[3]) {
		return errors.New("release record mismatch")
	}
	return nil
}

func immutableKV(kv *mvccpb.KeyValue) bool {
	return kv != nil && kv.Version == 1 && kv.CreateRevision > 0 && kv.ModRevision == kv.CreateRevision
}

func authConditions(keys commitKeys, fence domain.AuthFencePreconditions) []clientv3.Cmp {
	return []clientv3.Cmp{
		clientv3.Compare(clientv3.ModRevision(keys.fence), "=", int64(fence.FenceRevision)),
		clientv3.Compare(clientv3.ModRevision(keys.epoch), "=", int64(fence.EpochRevision)),
		clientv3.Compare(clientv3.Value(keys.epoch), "=", fence.AuthorityEpoch),
	}
}

func (s *Store) authConditions(keys commitKeys, fence domain.AuthFencePreconditions) []clientv3.Cmp {
	conditions := authConditions(keys, fence)
	if s.writer != nil {
		conditions = append(conditions, clientv3.Compare(clientv3.Value(keys.epoch), "=", s.writer.head.Epoch))
	}
	return conditions
}

func validateRequest(r controller.AtomicCommit) error {
	for _, field := range []string{r.TenantID, r.ResourceID, r.ActorID, r.RequestID, r.IdempotencyKey, r.AuthorizationFence.AuthorityEpoch} {
		if !utf8.ValidString(field) {
			return controller.ErrInvalidRequest
		}
	}
	if strings.TrimSpace(r.TenantID) == "" || strings.TrimSpace(r.ResourceID) == "" || strings.TrimSpace(r.ActorID) == "" || strings.TrimSpace(r.RequestID) == "" || strings.TrimSpace(r.IdempotencyKey) == "" || len(r.Content) == 0 || len(r.Content) > maxIntentBytes {
		return controller.ErrInvalidRequest
	}
	if len(r.TenantID) > 1024 || len(r.ResourceID) > 1024 || len(r.ActorID) > 1024 || len(r.RequestID) > 1024 || len(r.IdempotencyKey) > 1024 {
		return controller.ErrInvalidRequest
	}
	if r.Precondition != controller.CreateIfAbsent && r.Precondition != controller.UpdateRevision || r.Precondition == controller.CreateIfAbsent && r.ExpectedRevision != 0 || r.Precondition == controller.UpdateRevision && r.ExpectedRevision == 0 ||
		r.PlanHash != "" && !validDigest(r.PlanHash) {
		return controller.ErrInvalidRequest
	}
	f := r.AuthorizationFence
	if f.TenantID != r.TenantID || strings.TrimSpace(f.AuthorityEpoch) == "" || f.FenceRevision == 0 || f.EpochRevision == 0 || f.FenceRevision > math.MaxInt64 || f.EpochRevision > math.MaxInt64 {
		return controller.ErrAuthorizationChanged
	}
	return nil
}

func preconditionMatches(r controller.AtomicCommit, current currentRecord) bool {
	return r.Precondition == controller.CreateIfAbsent && current.Revision == 0 || r.Precondition == controller.UpdateRevision && current.Revision == r.ExpectedRevision
}

func readCurrent(kv *mvccpb.KeyValue) (currentRecord, error) {
	if kv == nil {
		return currentRecord{}, nil
	}
	var current currentRecord
	if err := decode(kv.Value, &current); err != nil || current.Revision == 0 || !validDigest(current.Digest) || !validWorkID(current.WorkID) {
		return currentRecord{}, errors.New("invalid current pointer")
	}
	return current, nil
}

func parseReplay(kv *mvccpb.KeyValue, expectedWorkID string) (idempotencyRecord, error) {
	var record idempotencyRecord
	if err := decode(kv.Value, &record); err != nil {
		var legacy legacyIdempotencyRecord
		if err := decode(kv.Value, &legacy); err != nil {
			return idempotencyRecord{}, controller.ErrOutcomeUnknown
		}
		record = idempotencyRecord{RequestDigest: legacy.RequestDigest, Result: legacy.Result}
	} else if record.SchemaVersion != 1 || strings.TrimSpace(record.ResourceID) == "" || len(record.ResourceID) > 1024 || !utf8.ValidString(record.ResourceID) {
		return idempotencyRecord{}, controller.ErrOutcomeUnknown
	}
	if !validDigest(record.RequestDigest) || record.Result.Revision == 0 || !validWorkID(record.Result.WorkID) || record.Result.WorkID != expectedWorkID {
		return idempotencyRecord{}, controller.ErrOutcomeUnknown
	}
	return record, nil
}

// legacyResource derives the original resource only from same-transaction,
// immutable work and audit records, under the same active fence and exact
// legacy idempotency record revision. It returns no history to the caller.
func (s *Store) legacyResource(ctx context.Context, request controller.AtomicCommit, keys commitKeys, idem *mvccpb.KeyValue, record idempotencyRecord) (string, error) {
	if !immutableKV(idem) {
		return "", controller.ErrOutcomeUnknown
	}
	history := keysFor(s.root, request, record.Result.Revision, record.Result.WorkID)
	conditions := append(s.authConditions(keys, request.AuthorizationFence),
		clientv3.Compare(clientv3.CreateRevision(keys.idem), "=", idem.CreateRevision),
		clientv3.Compare(clientv3.ModRevision(keys.idem), "=", idem.ModRevision),
		clientv3.Compare(clientv3.Value(keys.idem), "=", string(idem.Value)))
	response, err := s.txn(ctx).If(conditions...).Then(
		clientv3.OpGet(history.work), clientv3.OpGet(history.audit),
	).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return "", controller.ErrOutcomeUnknown
	}
	if !response.Succeeded {
		reads, err := transactionReads(response.Responses, 2)
		if err != nil {
			return "", controller.ErrOutcomeUnknown
		}
		if !validFence(reads[0], reads[1], request) {
			return "", controller.ErrAuthorizationChanged
		}
		return "", controller.ErrOutcomeUnknown
	}
	reads, err := transactionReads(response.Responses, 2)
	if err != nil || !immutableKV(reads[0]) || !immutableKV(reads[1]) || reads[0].CreateRevision != idem.CreateRevision || reads[1].CreateRevision != idem.CreateRevision {
		return "", controller.ErrOutcomeUnknown
	}
	var work workRecord
	var audit auditRecord
	if decode(reads[0].Value, &work) != nil || decode(reads[1].Value, &audit) != nil ||
		work.TenantID != request.TenantID || audit.TenantID != request.TenantID ||
		strings.TrimSpace(work.ResourceID) == "" || len(work.ResourceID) > 1024 || !utf8.ValidString(work.ResourceID) || audit.ResourceID != work.ResourceID ||
		work.Revision != record.Result.Revision || audit.Revision != record.Result.Revision ||
		work.WorkID != record.Result.WorkID || audit.WorkID != record.Result.WorkID ||
		audit.RequestDigest != record.RequestDigest || strings.TrimSpace(audit.ActorID) == "" || strings.TrimSpace(audit.RequestID) == "" {
		return "", controller.ErrOutcomeUnknown
	}
	return work.ResourceID, nil
}

func validWorkID(id string) bool {
	return strings.HasPrefix(id, "work-") && validDigest(strings.TrimPrefix(id, "work-"))
}

func validFence(fenceKV, epochKV *mvccpb.KeyValue, r controller.AtomicCommit) bool {
	if fenceKV == nil || epochKV == nil || fenceKV.ModRevision != int64(r.AuthorizationFence.FenceRevision) || epochKV.ModRevision != int64(r.AuthorizationFence.EpochRevision) || string(epochKV.Value) != r.AuthorizationFence.AuthorityEpoch {
		return false
	}
	var fence domain.AuthFence
	if err := decode(fenceKV.Value, &fence); err != nil {
		return false
	}
	observed := domain.ObservedAuthFence{Fence: fence, Revision: r.AuthorizationFence.FenceRevision}
	epoch := domain.TrustedAuthEpoch{TenantID: r.TenantID, Epoch: r.AuthorizationFence.AuthorityEpoch, Revision: r.AuthorizationFence.EpochRevision}
	use := domain.AuthUseRequest{TenantID: r.TenantID, ActorID: r.ActorID, ResourceID: r.ResourceID, Operation: controller.CommitIntentOperation}
	decision := domain.AuthDecisionEvidence{TenantID: r.TenantID, ActorID: r.ActorID, ResourceID: r.ResourceID, Operation: controller.CommitIntentOperation, AuthorityEpoch: fence.AuthorityEpoch, Generation: fence.Generation, Snapshot: fence.Snapshot, Verified: true, Allowed: true}
	_, err := controller.AuthorizeFenceUse(observed, epoch, use, decision)
	return err == nil
}

func decode(raw []byte, target any) error {
	if !validJSONUnicode(raw) {
		return errors.New("invalid Unicode in authority record")
	}
	t := reflect.TypeOf(target)
	if t == nil || t.Kind() != reflect.Pointer || t.Elem().Kind() != reflect.Struct {
		return errors.New("record target must be a struct pointer")
	}
	shape := json.NewDecoder(bytes.NewReader(raw))
	shape.UseNumber()
	if err := validateJSONShape(shape, t.Elem()); err != nil {
		return err
	}
	if _, err := shape.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// Reject malformed UTF-8 and unpaired escaped UTF-16 surrogates before
// encoding/json can silently replace them with U+FFFD.
func validJSONUnicode(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	inString := false
	for i := 0; i < len(raw); i++ {
		if !inString {
			if raw[i] == '"' {
				inString = true
			}
			continue
		}
		if raw[i] == '"' {
			inString = false
			continue
		}
		if raw[i] != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return false
		}
		if raw[i+1] != 'u' {
			i++
			continue
		}
		if i+6 > len(raw) {
			return false
		}
		first, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		if err != nil {
			return false
		}
		i += 5
		if first >= 0xdc00 && first <= 0xdfff {
			return false
		}
		if first >= 0xd800 && first <= 0xdbff {
			if i+7 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			second, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || second < 0xdc00 || second > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !inString
}

// encoding/json accepts duplicate keys and case-insensitive field names. An
// authority record must instead have exactly the declared keys once each,
// including nested records, and must never use null as an implicit zero.
func validateJSONShape(decoder *json.Decoder, typ reflect.Type) error {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return errors.New("missing or null value")
	}
	// Byte slices use JSON's base64 string representation.
	if typ.Kind() == reflect.Slice && typ.Elem().Kind() != reflect.Uint8 {
		if token != json.Delim('[') {
			return errors.New("expected array")
		}
		for decoder.More() {
			if err := validateJSONShape(decoder, typ.Elem()); err != nil {
				return err
			}
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
			return errors.New("incomplete array")
		}
		return nil
	}
	if typ.Kind() != reflect.Struct {
		if _, ok := token.(json.Delim); ok {
			return errors.New("unexpected compound value")
		}
		return nil // The second pass verifies scalar type and value.
	}
	if token != json.Delim('{') {
		return errors.New("expected record object")
	}
	fields := make(map[string]reflect.Type, typ.NumField())
	required := make(map[string]bool, typ.NumField())
	var collectFields func(reflect.Type, int) error
	collectFields = func(record reflect.Type, depth int) error {
		if depth > 16 {
			return errors.New("record embedding exceeds supported depth")
		}
		for i := 0; i < record.NumField(); i++ {
			field := record.Field(i)
			if !field.IsExported() {
				continue
			}
			name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			// encoding/json flattens unnamed embedded value records. Keep the
			// same wire shape while retaining duplicate and required-key checks.
			if field.Anonymous && name == "" && field.Type.Kind() == reflect.Struct {
				if err := collectFields(field.Type, depth+1); err != nil {
					return err
				}
				continue
			}
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			if _, exists := fields[name]; exists {
				return errors.New("ambiguous record fields")
			}
			fields[name] = field.Type
			if options != "omitempty" && options != "omitzero" {
				required[name] = true
			}
		}
		return nil
	}
	if err := collectFields(typ, 0); err != nil {
		return err
	}
	seen := make(map[string]bool, len(fields))
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return errors.New("invalid or duplicate record key")
		}
		fieldType, ok := fields[name]
		if !ok {
			return errors.New("unknown record key")
		}
		seen[name] = true
		delete(required, name)
		if err := validateJSONShape(decoder, fieldType); err != nil {
			return err
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') || len(required) != 0 {
		return errors.New("incomplete record")
	}
	return nil
}

func validDigest(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func digestRequest(r controller.AtomicCommit) [sha256.Size]byte {
	return r.RequestDigest()
}

func makeWorkID(tenant, key string) string { return makeSiteWorkID("", tenant, key) }

// workID derives the work identifier of one request. With a site configured the
// site is part of the digest, so the same idempotency key used at both sites
// yields two distinct work records instead of one that conflicts on replication.
func (s *Store) workID(tenant, key string) string { return makeSiteWorkID(s.site, tenant, key) }

func makeSiteWorkID(site, tenant, key string) string {
	h := sha256.New()
	fields := []string{"switchyard.work.v1", tenant, key}
	if site != "" {
		fields = []string{"switchyard.work.v2", site, tenant, key}
	}
	for _, value := range fields {
		hashField(h, []byte(value))
	}
	return "work-" + hex.EncodeToString(h.Sum(nil))
}

func hashField(h io.Writer, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(value)
}

func transactionReads(responses []*etcdserverpb.ResponseOp, count int) ([]*mvccpb.KeyValue, error) {
	if len(responses) != count {
		return nil, errors.New("invalid transaction response")
	}
	result := make([]*mvccpb.KeyValue, count)
	for i, response := range responses {
		if response == nil || response.GetResponseRange() == nil {
			return nil, errors.New("missing transaction range response")
		}
		kvs := response.GetResponseRange().Kvs
		if len(kvs) > 1 {
			return nil, errors.New("unexpected range result")
		}
		if len(kvs) == 1 {
			result[i] = kvs[0]
		}
	}
	return result, nil
}
