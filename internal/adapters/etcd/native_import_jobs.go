package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/nativeimport"
)

func (q *NativeImportQueue) EnqueueNativeImport(ctx context.Context, job nativeimport.BrokerJob) error {
	if !job.Valid() || job.Result != nil {
		return nativeimport.ErrBrokerInvalid
	}
	checks, err := q.userChecks(job.Scope, job.Fence)
	if err != nil {
		return err
	}
	value, err := json.Marshal(job)
	if err != nil || len(value) > maxNativeImportRecord {
		return nativeimport.ErrBrokerInvalid
	}
	index := nativeImportIndex{ID: job.Task.ID, Actor: job.Actor, Format: job.Task.Catalog.Format, Started: job.Started}
	indexValue, _ := json.Marshal(index)
	totalPrefix, scopePrefix := q.prefix+"jobs/", q.scopeIndex(job.Scope)
	jobKey, indexKey, sourceKey := q.jobKey(job.Task.ID), scopePrefix+job.Task.ID, q.sourceKey(job.Scope)
	for range 3 {
		snapshot, err := q.store.txn(ctx).If(checks...).Then(clientv3.OpGet(sourceKey),
			clientv3.OpGet(totalPrefix, clientv3.WithPrefix(), clientv3.WithCountOnly()), nativeImportIndexRead(scopePrefix)).Commit()
		if err != nil || snapshot == nil || snapshot.Header == nil || len(snapshot.Responses) != 3 {
			if err == nil && snapshot != nil && !snapshot.Succeeded {
				return controller.ErrAuthorizationChanged
			}
			return nativeimport.ErrBrokerUnavailable
		}
		if !snapshot.Succeeded {
			return controller.ErrAuthorizationChanged
		}
		sourceRow := oneWorkListRow(snapshot.Responses[0].GetResponseRange())
		source, live := readNativeImportHeartbeat(sourceRow, job.Scope)
		count := snapshot.Responses[1].GetResponseRange()
		indices, err := readNativeImportIndices(snapshot.Responses[2].GetResponseRange(), scopePrefix)
		if !live || !slices.Contains(source.Formats, job.Task.Catalog.Format) || count == nil || count.Count >= nativeimport.MaxJobs || err != nil {
			return nativeimport.ErrBrokerUnavailable
		}
		pending := 0
		for _, listed := range indices {
			if listed.Actor == job.Actor && !listed.Complete {
				pending++
			}
		}
		if pending >= 4 {
			return nativeimport.ErrBrokerUnavailable
		}
		node, err := q.nodeChecks(ctx, job.Scope, source.Certificate)
		if err != nil {
			return nativeimport.ErrBrokerUnavailable
		}
		lease, err := q.newLease(ctx, nativeimport.JobLifetime)
		if err != nil {
			return err
		}
		guards := append(slices.Clone(checks), node...)
		guards = append(guards, recordCondition(sourceKey, sourceRow), recordCondition(jobKey, nil), recordCondition(indexKey, nil),
			clientv3.Compare(clientv3.ModRevision(totalPrefix), "<", snapshot.Header.Revision+1).WithPrefix(),
			clientv3.Compare(clientv3.ModRevision(scopePrefix), "<", snapshot.Header.Revision+1).WithPrefix())
		written, err := q.store.txn(ctx).If(guards...).Then(clientv3.OpPut(jobKey, string(value), clientv3.WithLease(lease)),
			clientv3.OpPut(indexKey, string(indexValue), clientv3.WithLease(lease))).Commit()
		if err != nil || written == nil {
			return nativeimport.ErrBrokerUnavailable
		}
		if written.Succeeded {
			return nil
		}
	}
	return nativeimport.ErrBrokerUnavailable
}

func nativeImportIndexRead(prefix string) clientv3.Op {
	return clientv3.OpGet(prefix, clientv3.WithPrefix(), clientv3.WithLimit(nativeimport.MaxJobs+1))
}

func readNativeImportIndices(rows *etcdserverpb.RangeResponse, prefix string) ([]nativeImportIndex, error) {
	if rows == nil || rows.More || len(rows.Kvs) > nativeimport.MaxJobs {
		return nil, nativeimport.ErrBrokerUnavailable
	}
	indices := make([]nativeImportIndex, 0, len(rows.Kvs))
	for _, row := range rows.Kvs {
		indexed, ok := readNativeImportRecord[nativeImportIndex](row, 4096)
		if !ok || string(row.Key) != prefix+indexed.ID || !validDigest(indexed.ID) || indexed.Actor == "" ||
			!compiler.NativeImportSourceID(indexed.Format) || indexed.Started.IsZero() {
			return nil, nativeimport.ErrBrokerUnavailable
		}
		indices = append(indices, indexed)
	}
	return indices, nil
}

func readNativeImportJob(row *mvccpb.KeyValue, id string) (nativeimport.BrokerJob, error) {
	if row == nil {
		return nativeimport.BrokerJob{}, nativeimport.ErrBrokerNotFound
	}
	job, ok := readNativeImportRecord[nativeimport.BrokerJob](row, maxNativeImportRecord)
	if !ok || job.Task.ID != id || !job.Valid() {
		return nativeimport.BrokerJob{}, nativeimport.ErrBrokerUnavailable
	}
	return job, nil
}

func (q *NativeImportQueue) ReadNativeImportJob(ctx context.Context, tenant, actor, id string) (nativeimport.BrokerJob, error) {
	if !sandboxNodeID(tenant) || !sandboxNodeID(actor) || !validDigest(id) {
		return nativeimport.BrokerJob{}, nativeimport.ErrBrokerNotFound
	}
	response, err := q.store.txn(ctx).Then(clientv3.OpGet(q.jobKey(id))).Commit()
	if err != nil || response == nil || !response.Succeeded {
		return nativeimport.BrokerJob{}, nativeimport.ErrBrokerUnavailable
	}
	rows, err := transactionReads(response.Responses, 1)
	if err != nil {
		return nativeimport.BrokerJob{}, nativeimport.ErrBrokerUnavailable
	}
	job, err := readNativeImportJob(rows[0], id)
	if err != nil {
		return nativeimport.BrokerJob{}, err
	}
	if job.Scope.TenantID != tenant || job.Actor != actor {
		return nativeimport.BrokerJob{}, nativeimport.ErrBrokerNotFound
	}
	return job, nil
}

func (q *NativeImportQueue) PollNativeImport(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, formats []string) ([]byte, error) {
	if !validNativeImportFormats(formats) {
		return nil, nativeimport.ErrBrokerInvalid
	}
	identity, err := q.nodeChecks(ctx, scope, certificate)
	if err != nil {
		return nil, err
	}
	if err := q.publishHeartbeat(ctx, scope, certificate, formats, identity); err != nil {
		return nil, err
	}
	prefix := q.scopeIndex(scope)
	response, err := q.store.txn(ctx).If(identity...).Then(nativeImportIndexRead(prefix)).Commit()
	if err != nil || response == nil || !response.Succeeded || len(response.Responses) != 1 {
		return nil, nativeimport.ErrBrokerUnavailable
	}
	indices, err := readNativeImportIndices(response.Responses[0].GetResponseRange(), prefix)
	if err != nil {
		return nil, err
	}
	sort.Slice(indices, func(i, j int) bool {
		if !indices[i].Started.Equal(indices[j].Started) {
			return indices[i].Started.Before(indices[j].Started)
		}
		return indices[i].ID < indices[j].ID
	})
	for _, index := range indices {
		if index.Complete || !slices.Contains(formats, index.Format) {
			continue
		}
		task, err := q.claimNativeImport(ctx, scope, certificate, index.ID, formats, identity)
		if errors.Is(err, nativeimport.ErrBrokerNotFound) {
			continue
		}
		if err != nil || len(task) != 0 {
			return task, err
		}
	}
	return nil, nil
}

type nativeImportJobState struct {
	job    nativeimport.BrokerJob
	index  nativeImportIndex
	claim  nativeImportClaim
	rows   []*mvccpb.KeyValue
	keys   []string
	checks []clientv3.Cmp
}

func (q *NativeImportQueue) readNodeJob(ctx context.Context, scope domain.NodeRecoveryScope, id string, identity []clientv3.Cmp) (nativeImportJobState, error) {
	var empty nativeImportJobState
	keys := []string{q.jobKey(id), q.scopeIndex(scope) + id, q.claimKey(id)}
	response, err := q.store.txn(ctx).If(identity...).Then(clientv3.OpGet(keys[0]), clientv3.OpGet(keys[1]), clientv3.OpGet(keys[2])).Commit()
	if err != nil || response == nil {
		return empty, nativeimport.ErrBrokerUnavailable
	}
	if !response.Succeeded {
		return empty, nativeimport.ErrBrokerNotFound
	}
	rows, err := transactionReads(response.Responses, len(keys))
	if err != nil {
		return empty, nativeimport.ErrBrokerUnavailable
	}
	job, err := readNativeImportJob(rows[0], id)
	if err != nil {
		return empty, err
	}
	if job.Scope != scope {
		return empty, nativeimport.ErrBrokerNotFound
	}
	index, ok := readNativeImportRecord[nativeImportIndex](rows[1], 4096)
	if !ok || rows[0].Lease != rows[1].Lease || index.ID != id || index.Actor != job.Actor || index.Format != job.Task.Catalog.Format ||
		!index.Started.Equal(job.Started) || index.Complete != (job.Result != nil) {
		return empty, nativeimport.ErrBrokerUnavailable
	}
	var claim nativeImportClaim
	if rows[2] != nil {
		claim, ok = readNativeImportRecord[nativeImportClaim](rows[2], 4096)
		if !ok || claim.Scope != scope || claim.JobID != id || claim.Certificate == "" {
			return empty, nativeimport.ErrBrokerUnavailable
		}
	}
	userChecks, err := q.userChecks(scope, job.Fence)
	if err != nil {
		return empty, nativeimport.ErrBrokerNotFound
	}
	checks := append(userChecks, identity...)
	for i, key := range keys {
		checks = append(checks, recordCondition(key, rows[i]))
	}
	return nativeImportJobState{job: job, index: index, claim: claim, rows: rows, keys: keys, checks: checks}, nil
}

func (q *NativeImportQueue) claimNativeImport(ctx context.Context, scope domain.NodeRecoveryScope, certificate, id string, formats []string, identity []clientv3.Cmp) ([]byte, error) {
	state, err := q.readNodeJob(ctx, scope, id, identity)
	if err != nil {
		return nil, err
	}
	if state.job.Result != nil || !slices.Contains(formats, state.index.Format) || state.claim.Certificate != "" && state.claim.Certificate != certificate {
		return nil, nil
	}
	operation := clientv3.OpGet(state.keys[2])
	if state.claim.Certificate == "" {
		lease, err := q.newLease(ctx, nativeimport.ClaimLifetime)
		if err != nil {
			return nil, err
		}
		claim, _ := json.Marshal(nativeImportClaim{Scope: scope, Certificate: certificate, JobID: id})
		operation = clientv3.OpPut(state.keys[2], string(claim), clientv3.WithLease(lease))
	}
	response, err := q.store.txn(ctx).If(state.checks...).Then(operation).Commit()
	if err != nil || response == nil {
		return nil, nativeimport.ErrBrokerUnavailable
	}
	if !response.Succeeded {
		return nil, nil
	}
	return json.Marshal(state.job.Task)
}

func (q *NativeImportQueue) ReportNativeImport(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, result compiler.NativeImportResult, digest string) error {
	if !validDigest(result.ID) || !validDigest(digest) {
		return nativeimport.ErrBrokerInvalid
	}
	identity, err := q.nodeChecks(ctx, scope, certificate)
	if err != nil {
		return err
	}
	for range 3 {
		state, err := q.readNodeJob(ctx, scope, result.ID, identity)
		if err != nil {
			return err
		}
		if state.job.Result != nil {
			if state.job.ReportedBy != certificate {
				return nativeimport.ErrBrokerNotFound
			}
			if state.job.ResultDigest != digest {
				return nativeimport.ErrBrokerStale
			}
			proof, err := q.store.txn(ctx).If(state.checks...).Then(clientv3.OpGet(state.keys[0])).Commit()
			if err != nil || proof == nil {
				return nativeimport.ErrBrokerUnavailable
			}
			if !proof.Succeeded {
				return nativeimport.ErrBrokerNotFound
			}
			return nil
		}
		if state.claim.Certificate != certificate {
			return nativeimport.ErrBrokerNotFound
		}
		state.job.Result, state.job.ResultDigest, state.job.ReportedBy = &result, digest, certificate
		state.index.Complete = true
		if !state.job.Valid() {
			return nativeimport.ErrBrokerInvalid
		}
		job, err := json.Marshal(state.job)
		if err != nil || len(job) > maxNativeImportRecord {
			return nativeimport.ErrBrokerInvalid
		}
		index, _ := json.Marshal(state.index)
		lease := clientv3.LeaseID(state.rows[0].Lease)
		written, err := q.store.txn(ctx).If(state.checks...).Then(clientv3.OpPut(state.keys[0], string(job), clientv3.WithLease(lease)),
			clientv3.OpPut(state.keys[1], string(index), clientv3.WithLease(lease)), clientv3.OpDelete(state.keys[2])).Commit()
		if err != nil || written == nil {
			return nativeimport.ErrBrokerUnavailable
		}
		if written.Succeeded {
			return nil
		}
	}
	return nativeimport.ErrBrokerUnavailable
}
