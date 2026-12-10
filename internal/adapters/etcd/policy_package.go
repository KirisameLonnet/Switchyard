package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const maxPolicyPackageRecord = 2 * domain.MaxPolicyPackageDraftBytes

type policyPackageStorage struct {
	Record       domain.PolicyPackageRecord `json:"record"`
	CreateDigest string                     `json:"createDigest,omitempty"`
	UpdatedBy    string                     `json:"updatedBy"`
}

type policyPackageState struct {
	policyPackageStorage
	snapshot, archive, current *mvccpb.KeyValue
	keys                       commitKeys
	metadataKey, archiveKey    string
}

func policyPackageMetadataKey(root, tenant, resource string) string {
	return root + "/tenants/" + component(tenant) + "/policy-packages/" + component(resource) + "/draft"
}

func policyPackageArchiveKey(root, tenant, resource string) string {
	return policyPackageMetadataKey(root, tenant, resource) + "-archived"
}

func (s *Store) readPolicyPackage(ctx context.Context, request controller.AtomicIntentRead) (policyPackageState, error) {
	var empty policyPackageState
	if s == nil || s.writer == nil || ctx == nil || !domain.ValidPolicyPackageScope(request.TenantID, request.ResourceID) {
		return empty, domain.ErrPolicyPackageInvalid
	}
	fence := request.AuthorizationFence
	if fence.TenantID != request.TenantID || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 || fence.FenceRevision > math.MaxInt64 || fence.EpochRevision == 0 || fence.EpochRevision > math.MaxInt64 {
		return empty, controller.ErrAuthorizationUnknown
	}
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: "policy-package-store", AuthorizationFence: fence}
	keys := keysFor(s.root, scope, 0, "")
	metaKey := policyPackageMetadataKey(s.root, request.TenantID, request.ResourceID)
	archiveKey := policyPackageArchiveKey(s.root, request.TenantID, request.ResourceID)
	response, err := s.txn(ctx).If(s.authConditions(keys, fence)...).Then(
		clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(metaKey), clientv3.OpGet(archiveKey), clientv3.OpGet(keys.current), clientv3.OpGet(keys.identity),
	).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !response.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(response.Responses, 6)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !validFence(rows[0], rows[1], scope) {
		return empty, controller.ErrAuthorizationChanged
	}
	out := policyPackageState{snapshot: rows[2], archive: rows[3], current: rows[4], keys: keys, metadataKey: metaKey, archiveKey: archiveKey}
	if rows[2] != nil {
		if !durableAuthRecord(rows[2], maxPolicyPackageRecord) || decode(rows[2].Value, &out.policyPackageStorage) != nil || !validPolicyPackageStorage(out.policyPackageStorage, request.TenantID, request.ResourceID) {
			return empty, controller.ErrOutcomeUnknown
		}
		canonical, _ := json.Marshal(out.policyPackageStorage)
		if !bytes.Equal(canonical, rows[2].Value) {
			return empty, controller.ErrOutcomeUnknown
		}
	}
	if (rows[3] != nil) != out.Record.Archived || rows[3] != nil && (!immutableKV(rows[3]) || rows[3].Lease != 0 ||
		rows[2].ModRevision != rows[3].CreateRevision || string(rows[3].Value) != digestBytes(rows[2].Value)) {
		return empty, controller.ErrOutcomeUnknown
	}
	if rows[4] == nil && rows[5] != nil || rows[4] != nil && (!durableAuthRecord(rows[4], 64<<10) || !immutableKV(rows[5]) || rows[4].CreateRevision != rows[5].CreateRevision) {
		return empty, controller.ErrOutcomeUnknown
	}
	current, err := readCurrent(rows[4])
	if err != nil {
		return empty, err
	}
	out.Record.PublishedRevision = current.Revision
	return out, nil
}

func validPolicyPackageStorage(s policyPackageStorage, tenant, resource string) bool {
	r := s.Record
	return r.TenantID == tenant && r.ResourceID == resource && r.Revision != 0 && domain.ValidPolicyPackageName(r.Name) &&
		len(r.Draft) != 0 && len(r.Draft) <= domain.MaxPolicyPackageDraftBytes && r.DraftDigest == digestBytes(r.Draft) &&
		(s.CreateDigest == "" || validDigest(s.CreateDigest)) && sandboxNodeID(s.UpdatedBy)
}

// LookupPolicyPackage describes one resource the caller has independently
// authorized. Legacy publications have no metadata revision until first edit.
func (s *Store) LookupPolicyPackage(ctx context.Context, request controller.AtomicIntentRead) (domain.PolicyPackageRecord, bool, error) {
	state, err := s.readPolicyPackage(ctx, request)
	if err != nil {
		return domain.PolicyPackageRecord{}, false, err
	}
	if state.snapshot != nil {
		return state.Record, true, nil
	}
	native, _, err := s.lookupRegisteredNativePolicyDraft(ctx, request, state.Record.PublishedRevision)
	if err != nil {
		return domain.PolicyPackageRecord{}, false, err
	}
	if state.Record.PublishedRevision != 0 {
		return domain.PolicyPackageRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, Name: native.Name,
			PublishedRevision: state.Record.PublishedRevision}, true, nil
	}
	return native, native.Name != "", nil
}

func (s *Store) lookupRegisteredNativePolicyDraft(ctx context.Context, request controller.AtomicIntentRead, expected uint64) (domain.PolicyPackageRecord, []clientv3.Cmp, error) {
	var empty domain.PolicyPackageRecord
	query := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID,
		ActorID: "policy-package-store", AuthorizationFence: request.AuthorizationFence}
	keys := keysFor(s.root, query, 0, "")
	inputs, pins, err := s.readCompilationScope(ctx, query, keys, expected)
	if err != nil || inputs.Generation == 0 {
		return empty, nil, err
	}
	name := compiler.OpenWrtDNSPolicyDisplayName(inputs)
	if name == "" {
		name = compiler.OPNsenseDNSPolicyDisplayName(inputs)
	}
	if name == "" {
		name = compiler.MeshPolicyDisplayName(inputs)
	}
	if name == "" {
		return empty, nil, nil
	}
	raw, err := json.Marshal(map[string]any{"schemaVersion": compiler.IntentSnapshotSchemaVersion, "tenantId": request.TenantID,
		"defaultAction": map[string]string{"kind": "block"}, "addressGroups": []string{}, "rules": []string{}})
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	return domain.PolicyPackageRecord{TenantID: request.TenantID, ResourceID: request.ResourceID,
		Name: name, Draft: raw, DraftDigest: digestBytes(raw), PublishedRevision: expected}, pins, nil
}

// ReservePolicyPackageDraft saves configuration without creating Work,
// a publication, compilation inputs, or installable state. A nil draft
// checks for the original authorized reservation before a copy reads its
// source again. The caller must finish exact grant publication separately.
func (s *Store) ReservePolicyPackageDraft(ctx context.Context, actor string, fence domain.AuthFencePreconditions, request domain.PolicyPackageCreate, draft []byte) (domain.PolicyPackageRecord, error) {
	var empty domain.PolicyPackageRecord
	if !request.Valid() || !sandboxNodeID(actor) {
		return empty, domain.ErrPolicyPackageInvalid
	}
	id := domain.PolicyPackageID(request.TenantID, actor, request.OperationID)
	scope := controller.AtomicIntentRead{TenantID: request.TenantID, ResourceID: id, AuthorizationFence: fence}
	state, err := s.readPolicyPackage(ctx, scope)
	if err != nil {
		return empty, err
	}
	digest := request.RequestDigest(actor)
	if state.snapshot != nil {
		if state.CreateDigest != digest {
			return empty, domain.ErrPolicyPackageOperation
		}
		return state.Record, nil
	}
	if state.current != nil {
		return empty, domain.ErrPolicyPackageOperation
	}
	if draft == nil {
		return empty, controller.ErrIntentNotFound
	}
	if err := validatePolicyPackageDraft(request.TenantID, draft); err != nil {
		return empty, err
	}
	if err := s.validateFollow(ctx, request.TenantID, request.FollowObjectLibrary, draft); err != nil {
		return empty, err
	}
	newState := policyPackageStorage{Record: domain.PolicyPackageRecord{TenantID: request.TenantID, ResourceID: id, Name: request.Name, Revision: 1, Draft: bytes.Clone(draft), DraftDigest: digestBytes(draft),
		FollowObjectLibrary: request.FollowObjectLibrary},
		CreateDigest: digest, UpdatedBy: actor}
	written, err := s.writePolicyPackage(ctx, actor, scope, state, newState)
	if err != nil {
		return empty, err
	}
	if written {
		return newState.Record, nil
	}
	// A successful concurrent reservation with the same operation must be
	// replayable even when its original copy source is no longer current.
	return s.ReservePolicyPackageDraft(ctx, actor, fence, request, nil)
}

// UpdatePolicyPackageDraft compares the saved revision and, for initial
// edits of a legacy publication, the exact current published revision copied
// by the caller. Archives retain all immutable publishing records.
func (s *Store) UpdatePolicyPackageDraft(ctx context.Context, actor string, fence domain.AuthFencePreconditions, update domain.PolicyPackageUpdate, published controller.CurrentIntentRecord) (domain.PolicyPackageRecord, error) {
	var empty domain.PolicyPackageRecord
	if !update.Valid() || !sandboxNodeID(actor) || update.ExpectedRevision == math.MaxUint64 {
		return empty, domain.ErrPolicyPackageInvalid
	}
	scope := controller.AtomicIntentRead{TenantID: update.TenantID, ResourceID: update.ResourceID, AuthorizationFence: fence}
	state, err := s.readPolicyPackage(ctx, scope)
	if err != nil {
		return empty, err
	}
	if policyArchiveReplay(state, update, actor) {
		return state.Record, nil
	}
	if state.Record.Revision != update.ExpectedRevision {
		return empty, domain.ErrPolicyPackageRevision
	}
	if state.Record.Archived {
		return empty, domain.ErrPolicyPackageArchived
	}
	if update.Archive && !domain.IsManagedPolicyPackageID(update.ResourceID) {
		return empty, domain.ErrPolicyPackageDeployed
	}
	next := state.policyPackageStorage
	next.UpdatedBy = actor
	if err := s.validateFollowedPolicy(ctx, update, state); err != nil {
		return empty, err
	}
	var inputPins []clientv3.Cmp
	if state.snapshot == nil && state.current == nil {
		native, pins, err := s.lookupRegisteredNativePolicyDraft(ctx, scope, 0)
		if err != nil {
			return empty, err
		}
		if native.Name == "" {
			return empty, controller.ErrIntentNotFound
		}
		next.Record, inputPins = native, pins
	} else if state.snapshot == nil {
		if published.ResourceID != update.ResourceID || published.TenantID != update.TenantID || published.Revision != state.Record.PublishedRevision ||
			published.Digest != digestBytes(published.Content) {
			return empty, domain.ErrPolicyPackageRevision
		}
		name := update.ResourceID
		if update.Name != nil {
			name = *update.Name
		}
		next.Record = domain.PolicyPackageRecord{TenantID: update.TenantID, ResourceID: update.ResourceID, Name: name, Draft: bytes.Clone(published.Content),
			DraftDigest: published.Digest, PublishedRevision: published.Revision}
	}
	if update.ExpectedDigest != "" && update.ExpectedDigest != next.Record.DraftDigest {
		return empty, domain.ErrPolicyPackageRevision
	}
	if update.Name != nil {
		next.Record.Name = *update.Name
	}
	if update.FollowObjectLibrary != nil {
		next.Record.FollowObjectLibrary = *update.FollowObjectLibrary
	}
	if update.Draft != nil {
		next.Record.Draft = bytes.Clone(update.Draft)
		next.Record.DraftDigest = digestBytes(update.Draft)
	}
	if err := validatePolicyPackageDraft(update.TenantID, next.Record.Draft); err != nil {
		return empty, err
	}
	if update.Archive && state.current != nil {
		pins, err := s.pinPolicyPackageArchive(ctx, scope, state)
		if err != nil {
			return empty, err
		}
		inputPins = append(inputPins, pins...)
	}
	next.Record.Revision++
	next.Record.Archived = update.Archive
	if !validPolicyPackageStorage(next, update.TenantID, update.ResourceID) {
		return empty, domain.ErrPolicyPackageInvalid
	}
	written, err := s.writePolicyPackage(ctx, actor, scope, state, next, inputPins...)
	if err != nil {
		return empty, err
	}
	if !written {
		latest, err := s.readPolicyPackage(ctx, scope)
		if err != nil {
			return empty, err
		}
		if policyArchiveReplay(latest, update, actor) {
			return latest.Record, nil
		}
		return empty, domain.ErrPolicyPackageRevision
	}
	return next.Record, nil
}

// validateFollowedPolicy refuses to pin a follow declaration on a draft that
// does not already use that library. Following is a promise about the exact
// references in the draft, not a way to introduce a library the operator never
// selected. An empty declaration is always allowed.
func (s *Store) validateFollowedPolicy(ctx context.Context, update domain.PolicyPackageUpdate, state policyPackageState) error {
	if update.FollowObjectLibrary == nil {
		return nil
	}
	draft := state.Record.Draft
	if update.Draft != nil {
		draft = update.Draft
	}
	return s.validateFollow(ctx, update.TenantID, *update.FollowObjectLibrary, draft)
}

// validateFollow accepts an empty declaration or a library the draft uses,
// either by pinning one of its scoped groups or by mirroring one of its
// rule-source groups.
func (s *Store) validateFollow(ctx context.Context, tenant, library string, draft []byte) error {
	if library == "" {
		return nil
	}
	if len(draft) == 0 {
		return domain.ErrPolicyPackageInvalid
	}
	ids, err := compiler.IntentObjectLibraryIDs(tenant, draft)
	if err != nil {
		return domain.ErrPolicyPackageInvalid
	}
	if slices.Contains(ids, library) {
		return nil
	}
	registration, err := s.RuleSourceRegistration(ctx, tenant, library)
	if err != nil || len(registration.Sources.Sources) == 0 {
		return domain.ErrPolicyPackageInvalid
	}
	groups, err := compiler.IntentAddressGroupIDs(tenant, draft)
	if err != nil {
		return domain.ErrPolicyPackageInvalid
	}
	for _, source := range registration.Sources.Sources {
		if slices.Contains(groups, source.GroupID) {
			return nil
		}
	}
	return domain.ErrPolicyPackageInvalid
}

func policyArchiveReplay(state policyPackageState, update domain.PolicyPackageUpdate, actor string) bool {
	return update.Archive && state.Record.Archived && update.ExpectedRevision+1 == state.Record.Revision && state.UpdatedBy == actor &&
		(update.ExpectedDigest == "" || update.ExpectedDigest == state.Record.DraftDigest)
}

func validatePolicyPackageDraft(tenant string, content []byte) error {
	if len(content) == 0 || len(content) > domain.MaxPolicyPackageDraftBytes {
		return domain.ErrPolicyPackageInvalid
	}
	draft := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "saved-draft", Digest: digestBytes(content), Content: content}
	if _, err := compiler.AnalyzePolicyDraftSnapshot(tenant, draft); err != nil {
		return domain.ErrPolicyPackageInvalid
	}
	return nil
}

func (s *Store) writePolicyPackage(ctx context.Context, actor string, request controller.AtomicIntentRead, state policyPackageState, next policyPackageStorage, inputPins ...clientv3.Cmp) (bool, error) {
	content, err := json.Marshal(next)
	if err != nil || len(content) > maxPolicyPackageRecord {
		return false, domain.ErrPolicyPackageInvalid
	}
	history := state.metadataKey + "/revisions/" + strconv.FormatUint(next.Record.Revision, 10)
	conditions := append(s.authConditions(state.keys, request.AuthorizationFence),
		recordCondition(state.metadataKey, state.snapshot), recordCondition(state.archiveKey, state.archive), recordCondition(state.keys.current, state.current),
		clientv3.Compare(clientv3.Version(history), "=", 0))
	conditions = append(conditions, inputPins...)
	if !next.Record.Archived && next.Record.DraftDigest != state.Record.DraftDigest {
		egresses, err := s.pinPolicyRegisteredEgresses(ctx, request.TenantID, request.AuthorizationFence, next.Record.Draft)
		if err != nil {
			return false, err
		}
		conditions = append(conditions, egresses...)
		pinned, err := s.pinPolicyLibraryGroups(ctx, controller.AtomicCommit{
			TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: actor,
			AuthorizationFence: request.AuthorizationFence, Content: next.Record.Draft,
		})
		if err != nil {
			return false, err
		}
		conditions = append(conditions, pinned...)
		libraries, err := s.pinPolicyObjectLibraries(ctx, controller.AtomicCommit{
			TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: actor,
			AuthorizationFence: request.AuthorizationFence,
		}, next.Record.Draft)
		if err != nil {
			return false, err
		}
		conditions = append(conditions, libraries...)
	}
	writes := []clientv3.Op{clientv3.OpPut(state.metadataKey, string(content)), clientv3.OpPut(history, string(content))}
	if next.Record.Archived {
		writes = append(writes, clientv3.OpPut(state.archiveKey, digestBytes(content)))
	}
	reply, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil {
		return false, controller.ErrOutcomeUnknown
	}
	return reply.Succeeded, nil
}

// policyPackagePublicationConditions must be added to the same transaction
// that advances the current policy revision, including a first publication.
func (s *Store) policyPackagePublicationConditions(ctx context.Context, request controller.AtomicCommit) ([]clientv3.Cmp, error) {
	guards, err := s.pinPolicyRegisteredEgresses(ctx, request.TenantID, request.AuthorizationFence, request.Content)
	if errors.Is(err, domain.ErrEgressRegistrationArchived) {
		return nil, controller.ErrPlanConflict
	}
	if err != nil {
		return nil, err
	}
	pinned, err := s.pinPolicyLibraryGroups(ctx, request)
	if errors.Is(err, domain.ErrPolicyPackageInvalid) {
		return nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", Field: "libraryGroup", Details: "the exact published object group could not be verified"})
	}
	if err != nil {
		return nil, err
	}
	guards = append(guards, pinned...)
	libraries, err := s.pinPolicyObjectLibraries(ctx, request, request.Content)
	if errors.Is(err, domain.ErrObjectLibraryArchived) {
		return nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", Field: "objectLibrary", Details: "the selected object library is archived"})
	}
	if err != nil {
		return nil, err
	}
	guards = append(guards, libraries...)
	if !domain.IsManagedPolicyPackageID(request.ResourceID) {
		return guards, nil
	}
	scope := controller.AtomicIntentRead{TenantID: request.TenantID, ResourceID: request.ResourceID, AuthorizationFence: request.AuthorizationFence}
	state, err := s.readPolicyPackage(ctx, scope)
	if err != nil {
		return nil, err
	}
	if state.Record.Archived {
		return nil, controller.ErrRevisionConflict
	}
	if state.snapshot == nil {
		return nil, controller.ErrInvalidRequest
	}
	return append(guards, recordCondition(state.archiveKey, nil)), nil
}
