package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const maxObjectLibraryMetadata = 8 << 10

type objectLibraryMetadataStorage struct {
	Record       domain.ObjectLibraryMetadata `json:"record"`
	CreateDigest string                       `json:"createDigest,omitempty"`
}

type objectLibraryRenameReceipt struct {
	Record        domain.ObjectLibraryMetadata `json:"record"`
	RequestDigest string                       `json:"requestDigest"`
}

func objectLibraryMetadataKey(keys commitKeys) string {
	return keys.current + "-object-library-metadata"
}

func (s *Store) objectLibraryLifecycleScope(ctx context.Context, tenant, resource, actor string, fence domain.AuthFencePreconditions) (controller.AtomicCommit, error) {
	var empty controller.AtomicCommit
	if s == nil || s.writer == nil || ctx == nil || !sandboxNodeID(tenant) || !domain.IsObjectLibraryResourceID(resource) || !sandboxNodeID(actor) {
		return empty, controller.ErrInvalidRequest
	}
	if fence.TenantID != tenant || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 || fence.FenceRevision > math.MaxInt64 ||
		fence.EpochRevision == 0 || fence.EpochRevision > math.MaxInt64 {
		return empty, controller.ErrAuthorizationUnknown
	}
	return controller.AtomicCommit{TenantID: tenant, ResourceID: resource, ActorID: actor, AuthorizationFence: fence}, nil
}

func validObjectLibraryMetadata(record domain.ObjectLibraryMetadata, scope controller.AtomicCommit) bool {
	return record.Valid() && record.Revision != 0 && record.TenantID == scope.TenantID &&
		domain.ObjectLibraryResourceID(record.TenantID, record.LibraryID) == scope.ResourceID
}

func decodeObjectLibraryMetadata(row *mvccpb.KeyValue, scope controller.AtomicCommit) (objectLibraryMetadataStorage, error) {
	var value objectLibraryMetadataStorage
	if row == nil {
		return value, nil
	}
	if !durableAuthRecord(row, maxObjectLibraryMetadata) || decode(row.Value, &value) != nil || !validObjectLibraryMetadata(value.Record, scope) ||
		(value.CreateDigest != "" && !validDigest(value.CreateDigest)) || value.Record.Revision != uint64(row.Version) {
		return objectLibraryMetadataStorage{}, controller.ErrOutcomeUnknown
	}
	canonical, _ := json.Marshal(value)
	if !bytes.Equal(canonical, row.Value) {
		return objectLibraryMetadataStorage{}, controller.ErrOutcomeUnknown
	}
	return value, nil
}

// LookupObjectLibraryMetadata reads only the exact already-authorized resource.
// Older libraries can have a source registration without saved metadata.
func (s *Store) LookupObjectLibraryMetadata(ctx context.Context, request controller.AtomicIntentRead) (domain.ObjectLibraryMetadata, bool, error) {
	scope, err := s.objectLibraryLifecycleScope(ctx, request.TenantID, request.ResourceID, "object-library-metadata-read", request.AuthorizationFence)
	if err != nil {
		return domain.ObjectLibraryMetadata{}, false, err
	}
	keys := keysFor(s.root, scope, 0, "")
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(objectLibraryMetadataKey(keys))})
	if err != nil {
		return domain.ObjectLibraryMetadata{}, false, err
	}
	row := oneWorkListRow(rows[0])
	stored, err := decodeObjectLibraryMetadata(row, scope)
	return stored.Record, row != nil && err == nil, err
}

// ReserveObjectLibrary atomically names a freshly allocated library and
// publishes the explicit empty source generation required by the existing
// compiler. It creates no object publication or Work.
func (s *Store) ReserveObjectLibrary(ctx context.Context, actor string, fence domain.AuthFencePreconditions, request domain.ObjectLibraryCreate) error {
	if !request.Valid() {
		return controller.ErrInvalidRequest
	}
	library := request.LibraryID(actor)
	scope, err := s.objectLibraryLifecycleScope(ctx, request.TenantID, domain.ObjectLibraryResourceID(request.TenantID, library), actor, fence)
	if err != nil {
		return err
	}
	keys := keysFor(s.root, scope, 0, "")
	metadataKey, sourceKey := objectLibraryMetadataKey(keys), objectLibrarySourcesKey(keys)
	registration := domain.ObjectLibrarySourcesRegistration{
		SchemaVersion: domain.ObjectLibrarySourcesVersion, TenantID: scope.TenantID, LibraryID: library, Generation: 1,
		Sources: domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, TenantID: scope.TenantID, Sources: []domain.IPRuleSourceVersion{}},
	}
	sources, _ := json.Marshal(registration)
	if _, err := compiler.ParseObjectLibrarySources(sources); err != nil {
		return controller.ErrOutcomeUnknown
	}
	metadata := objectLibraryMetadataStorage{Record: domain.ObjectLibraryMetadata{TenantID: scope.TenantID, LibraryID: library, Name: request.Name, Revision: 1},
		CreateDigest: request.RequestDigest(actor)}
	raw, _ := json.Marshal(metadata)
	checks := s.authConditions(keys, fence)
	for _, key := range []string{metadataKey, sourceKey, inputFenceKey(sourceKey), keys.current, keys.identity} {
		checks = append(checks, recordCondition(key, nil))
	}
	checks = append(checks, clientv3.Compare(clientv3.Version(sourceKey+"/"), "=", 0).WithPrefix(), clientv3.Compare(clientv3.Version(keys.history), "=", 0).WithPrefix())
	response, err := s.txn(ctx).If(checks...).Then(clientv3.OpPut(metadataKey, string(raw)), clientv3.OpPut(sourceKey, string(sources)),
		clientv3.OpPut(inputGenerationKey(sourceKey, registration.Generation), string(sources)), clientv3.OpPut(inputFenceKey(sourceKey), inputFenceValue(registration.Generation, sources))).Commit()
	if err != nil || response == nil {
		return controller.ErrOutcomeUnknown
	}
	if response.Succeeded {
		return nil
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(metadataKey)})
	if err != nil {
		return err
	}
	stored, err := decodeObjectLibraryMetadata(oneWorkListRow(rows[0]), scope)
	if err != nil {
		return err
	}
	if stored.CreateDigest != metadata.CreateDigest {
		return domain.ErrObjectLibraryOperation
	}
	return nil
}

func (s *Store) RenameObjectLibrary(ctx context.Context, actor string, fence domain.AuthFencePreconditions, rename domain.ObjectLibraryRename) (domain.ObjectLibraryMetadata, error) {
	var empty domain.ObjectLibraryMetadata
	if !rename.Valid() {
		return empty, controller.ErrInvalidRequest
	}
	scope, err := s.objectLibraryLifecycleScope(ctx, rename.TenantID, domain.ObjectLibraryResourceID(rename.TenantID, rename.LibraryID), actor, fence)
	if err != nil {
		return empty, err
	}
	// The source registration proves this is an existing library, including
	// a legacy unpublished one whose display name has never been set.
	if _, err := s.LookupObjectLibrarySources(ctx, controller.AtomicIntentRead{TenantID: scope.TenantID, ResourceID: scope.ResourceID, AuthorizationFence: fence}); err != nil {
		return empty, err
	}
	keys := keysFor(s.root, scope, 0, "")
	metadataKey := objectLibraryMetadataKey(keys)
	operationKey := metadataKey + "/renames/" + component(actor) + "/" + component(rename.OperationID)
	digest := rename.RequestDigest(actor)
	reads := []clientv3.Op{clientv3.OpGet(metadataKey), clientv3.OpGet(operationKey)}
	for range 2 {
		rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, reads)
		if err != nil {
			return empty, err
		}
		current, prior := oneWorkListRow(rows[0]), oneWorkListRow(rows[1])
		stored, err := decodeObjectLibraryMetadata(current, scope)
		if err != nil {
			return empty, err
		}
		if prior != nil {
			var receipt objectLibraryRenameReceipt
			if current == nil || !durableAuthRecord(prior, maxObjectLibraryMetadata) || !immutableKV(prior) || prior.ModRevision > current.ModRevision ||
				decode(prior.Value, &receipt) != nil || !validObjectLibraryMetadata(receipt.Record, scope) ||
				receipt.Record.Revision > stored.Record.Revision || !validDigest(receipt.RequestDigest) {
				return empty, controller.ErrOutcomeUnknown
			}
			if receipt.RequestDigest != digest {
				return empty, domain.ErrObjectLibraryOperation
			}
			return receipt.Record, nil
		}
		if stored.Record.Archived {
			return empty, domain.ErrObjectLibraryArchived
		}
		if stored.Record.Revision != rename.ExpectedRevision {
			return empty, domain.ErrObjectLibraryNameRevision
		}
		stored.Record = domain.ObjectLibraryMetadata{TenantID: rename.TenantID, LibraryID: rename.LibraryID, Name: rename.Name, Revision: rename.ExpectedRevision + 1}
		value, _ := json.Marshal(stored)
		receipt, _ := json.Marshal(objectLibraryRenameReceipt{Record: stored.Record, RequestDigest: digest})
		checks := append(s.authConditions(keys, fence), recordCondition(metadataKey, current), recordCondition(operationKey, nil))
		response, err := s.txn(ctx).If(checks...).Then(clientv3.OpPut(metadataKey, string(value)), clientv3.OpPut(operationKey, string(receipt))).Commit()
		if err != nil || response == nil {
			return empty, controller.ErrOutcomeUnknown
		}
		if response.Succeeded {
			return stored.Record, nil
		}
	}
	return empty, controller.ErrOutcomeUnknown
}
