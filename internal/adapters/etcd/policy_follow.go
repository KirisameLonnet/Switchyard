package etcd

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/rulesourcerefresh"
)

// transactionRange returns every row of the single range response in one
// read-only transaction.
func transactionRange(responses []*etcdserverpb.ResponseOp) ([]*mvccpb.KeyValue, error) {
	if len(responses) != 1 || responses[0] == nil || responses[0].GetResponseRange() == nil {
		return nil, errors.New("missing transaction range response")
	}
	return responses[0].GetResponseRange().Kvs, nil
}

// ListFollowingPolicies scans this tenant's saved policy drafts for an exact
// follow declaration. It is an internal control-writer read used by the
// refresh coordinator; no browser grant can reach it.
func (s *Store) ListFollowingPolicies(ctx context.Context, tenant, library string) ([]rulesourcerefresh.FollowingPolicy, error) {
	if s == nil || s.client == nil || ctx == nil || !(domain.ObjectLibraryScope{TenantID: tenant, LibraryID: library}).Valid() {
		return nil, controller.ErrInvalidRequest
	}
	prefix := s.root + "/tenants/" + component(tenant) + "/policy-packages/"
	reply, err := s.txn(ctx).Then(clientv3.OpGet(prefix, clientv3.WithPrefix())).Commit()
	if err != nil || reply == nil {
		return nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionRange(reply.Responses)
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	current := func(resource string) (uint64, string, []byte, error) {
		keys := keysFor(s.root, controller.AtomicCommit{TenantID: tenant, ResourceID: resource}, 0, "")
		read, err := s.txn(ctx).Then(clientv3.OpGet(keys.current)).Commit()
		if err != nil {
			return 0, "", nil, controller.ErrOutcomeUnknown
		}
		values, err := transactionReads(read.Responses, 1)
		if err != nil {
			return 0, "", nil, controller.ErrOutcomeUnknown
		}
		if values[0] == nil {
			return 0, "", nil, nil
		}
		row, err := readCurrent(values[0])
		if err != nil || row.Revision == 0 {
			return 0, "", nil, controller.ErrOutcomeUnknown
		}
		versionKey := keysFor(s.root, controller.AtomicCommit{TenantID: tenant, ResourceID: resource}, row.Revision, row.WorkID).version
		proof, err := s.txn(ctx).Then(clientv3.OpGet(versionKey)).Commit()
		if err != nil {
			return 0, "", nil, controller.ErrOutcomeUnknown
		}
		records, err := transactionReads(proof.Responses, 1)
		if err != nil || records[0] == nil {
			return 0, "", nil, controller.ErrOutcomeUnknown
		}
		var version versionRecord
		if decode(records[0].Value, &version) != nil || version.Revision != row.Revision || version.Digest != row.Digest || digestBytes(version.Content) != row.Digest {
			return 0, "", nil, controller.ErrOutcomeUnknown
		}
		return row.Revision, row.Digest, bytes.Clone(version.Content), nil
	}
	var result []rulesourcerefresh.FollowingPolicy
	for _, kv := range rows {
		suffix, found := strings.CutPrefix(string(kv.Key), prefix)
		if !found {
			continue
		}
		name, tail, separated := strings.Cut(suffix, "/")
		if !separated || tail != "draft" {
			continue
		}
		resource, valid := canonicalCatalogComponent(name)
		if !valid {
			continue
		}
		var stored policyPackageStorage
		if !durableAuthRecord(kv, maxPolicyPackageRecord) || decode(kv.Value, &stored) != nil ||
			!validPolicyPackageStorage(stored, tenant, resource) || stored.Record.Archived {
			return nil, controller.ErrOutcomeUnknown
		}
		if stored.Record.FollowObjectLibrary != library {
			continue
		}
		// Following is a promise about the data plane, so the published content
		// is the base to re-pin. A package never published uses its draft.
		published, publishedDigest, content, err := current(resource)
		if err != nil {
			return nil, err
		}
		if content == nil {
			content = bytes.Clone(stored.Record.Draft)
		}
		result = append(result, rulesourcerefresh.FollowingPolicy{ResourceID: resource, Name: stored.Record.Name,
			DraftRevision: stored.Record.Revision, DraftDigest: stored.Record.DraftDigest,
			PublishedRevision: published, PublishedDigest: publishedDigest, Draft: content})
	}
	slices.SortFunc(result, func(a, b rulesourcerefresh.FollowingPolicy) int { return strings.Compare(a.ResourceID, b.ResourceID) })
	return result, nil
}
