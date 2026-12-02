package etcd

import (
	"context"
	"encoding/json"
	"math"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func objectLibraryArchiveKey(keys commitKeys) string {
	return objectLibraryMetadataKey(keys) + "/archived"
}

func (s *Store) objectLibraryArchiveHead(tenant string) string {
	return s.root + "/tenants/" + component(tenant) + "/object-library-archive-head"
}

func (s *Store) pinOpenObjectLibrary(ctx context.Context, scope controller.AtomicCommit, keys commitKeys) (clientv3.Cmp, error) {
	marker := objectLibraryArchiveKey(keys)
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(marker)})
	if err != nil {
		return clientv3.Cmp{}, err
	}
	if oneWorkListRow(rows[0]) != nil {
		return clientv3.Cmp{}, domain.ErrObjectLibraryArchived
	}
	return recordCondition(marker, nil), nil
}

func (s *Store) ArchiveObjectLibrary(ctx context.Context, actor string, fence domain.AuthFencePreconditions,
	request domain.ObjectLibraryArchive) (domain.ObjectLibraryMetadata, error) {
	var empty domain.ObjectLibraryMetadata
	if !request.Valid() {
		return empty, controller.ErrInvalidRequest
	}
	scope, err := s.objectLibraryLifecycleScope(ctx, request.TenantID, domain.ObjectLibraryResourceID(request.TenantID, request.LibraryID), actor, fence)
	if err != nil {
		return empty, err
	}
	keys := keysFor(s.root, scope, 0, "")
	metadata, marker := objectLibraryMetadataKey(keys), objectLibraryArchiveKey(keys)
	digest := request.RequestDigest(actor)
	guards := s.authConditions(keys, fence)
	for range 2 {
		view, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(metadata), clientv3.OpGet(marker)).Commit()
		if err != nil || view == nil || view.Header == nil || view.Header.Revision <= 0 || view.Header.Revision == math.MaxInt64 {
			return empty, controller.ErrOutcomeUnknown
		}
		if !view.Succeeded {
			return empty, controller.ErrAuthorizationChanged
		}
		rows, err := transactionReads(view.Responses, 2)
		if err != nil {
			return empty, err
		}
		stored, err := decodeObjectLibraryMetadata(rows[0], scope)
		if err != nil {
			return empty, err
		}
		if stored.CreateDigest == "" {
			return empty, controller.ErrInvalidRequest
		}
		if stored.Record.Archived != (rows[1] != nil) {
			return empty, controller.ErrOutcomeUnknown
		}
		if stored.Record.Archived {
			if !immutableKV(rows[1]) || rows[1].ModRevision != rows[0].ModRevision || !validDigest(string(rows[1].Value)) {
				return empty, controller.ErrOutcomeUnknown
			}
			if string(rows[1].Value) != digest {
				return empty, domain.ErrObjectLibraryArchived
			}
			return stored.Record, nil
		}
		if stored.Record.Revision != request.ExpectedRevision {
			return empty, domain.ErrObjectLibraryNameRevision
		}
		pins, err := s.scanObjectLibraryReferences(ctx, scope, keys, request.LibraryID, view.Header.Revision,
			func(domain.ObjectLibraryPolicyReference) error { return domain.ErrObjectLibraryInUse },
			func(domain.RoleBindingSubject) error { return domain.ErrObjectLibraryInUse })
		if err != nil {
			return empty, err
		}
		stored.Record.Archived = true
		stored.Record.Revision++
		raw, _ := json.Marshal(stored)
		checks := append(s.authConditions(keys, fence), recordCondition(metadata, rows[0]), recordCondition(marker, nil))
		checks = append(checks, pins...)
		out, err := s.txn(ctx).If(checks...).Then(clientv3.OpPut(metadata, string(raw)), clientv3.OpPut(marker, digest),
			clientv3.OpPut(s.objectLibraryArchiveHead(request.TenantID), digest)).Commit()
		if err != nil || out == nil {
			return empty, controller.ErrOutcomeUnknown
		}
		if out.Succeeded {
			return stored.Record, nil
		}
	}
	return empty, controller.ErrRevisionConflict
}

// Pin the archive status at every operation that creates a live reference.
func (s *Store) pinPolicyObjectLibraries(ctx context.Context, request controller.AtomicCommit, content []byte) ([]clientv3.Cmp, error) {
	if len(content) == 0 {
		return nil, nil
	}
	ids, err := compiler.IntentObjectLibraryIDs(request.TenantID, content)
	if err != nil {
		return nil, domain.ErrPolicyPackageInvalid
	}
	if len(ids) == 0 {
		return nil, nil
	}
	keys := keysFor(s.root, request, 0, "")
	head := s.objectLibraryArchiveHead(request.TenantID)
	rows, err := s.readAuthorizedWorkRanges(ctx, request, keys, nil, []clientv3.Op{clientv3.OpGet(head)})
	if err != nil {
		return nil, err
	}
	pin := recordCondition(head, oneWorkListRow(rows[0]))
	// Batch reads while keeping the write transaction independent of the
	// number of references. Any concurrent archive advances the same head.
	for batch := range slices.Chunk(ids, 64) {
		reads := make([]clientv3.Op, 0, len(batch))
		for _, id := range batch {
			libraryScope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: domain.ObjectLibraryResourceID(request.TenantID, id)}
			reads = append(reads, clientv3.OpGet(objectLibraryArchiveKey(keysFor(s.root, libraryScope, 0, ""))))
		}
		rows, err := s.readAuthorizedWorkRanges(ctx, request, keys, nil, reads)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if oneWorkListRow(row) != nil {
				return nil, domain.ErrObjectLibraryArchived
			}
		}
	}
	return []clientv3.Cmp{pin}, nil
}
