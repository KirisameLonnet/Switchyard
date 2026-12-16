package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/nativeimport"
)

const maxNativeImportRecord = 1200 << 10 // Two bounded wire messages and the base64 draft.

type NativeImportQueue struct {
	store      *Store
	prefix     string
	principals map[string]domain.NodeRecoveryScope
}

var _ nativeimport.BrokerStore = (*NativeImportQueue)(nil)

func NewNativeImportQueue(store *Store, staticPrincipals map[string]domain.NodeRecoveryScope) (*NativeImportQueue, error) {
	if store == nil || store.client == nil || store.writer == nil {
		return nil, ErrIndependentEpochRequired
	}
	principals := make(map[string]domain.NodeRecoveryScope, len(staticPrincipals))
	for fingerprint, scope := range staticPrincipals {
		if !validDigest(fingerprint) || !validNativeImportScope(scope) {
			return nil, nativeimport.ErrBrokerInvalid
		}
		principals["mtls:v1:"+fingerprint] = scope
	}
	return &NativeImportQueue{store: store, principals: principals, prefix: store.root + "/native-import/" + component(store.writer.head.Epoch) + "/"}, nil
}

func validNativeImportScope(scope domain.NodeRecoveryScope) bool {
	return (domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "native-import"}).Valid()
}

func validNativeImportFormats(formats []string) bool {
	if formats == nil || len(formats) > 3 {
		return false
	}
	for i, format := range formats {
		if !compiler.NativeImportSourceID(format) || i > 0 && formats[i-1] >= format {
			return false
		}
	}
	return true
}

func (q *NativeImportQueue) jobKey(id string) string   { return q.prefix + "jobs/" + id }
func (q *NativeImportQueue) claimKey(id string) string { return q.prefix + "claims/" + id }
func (q *NativeImportQueue) scopeIndex(scope domain.NodeRecoveryScope) string {
	return q.prefix + "queues/" + encodeKeyParts(scope.TenantID, scope.NodeID, scope.NamespaceID) + "/"
}
func (q *NativeImportQueue) sourceKey(scope domain.NodeRecoveryScope) string {
	return q.prefix + "sources/" + encodeKeyParts(scope.TenantID, scope.NodeID, scope.NamespaceID)
}

type nativeImportHeartbeat struct {
	Scope       domain.NodeRecoveryScope `json:"scope"`
	Certificate string                   `json:"certificate"`
	Formats     []string                 `json:"formats"`
}

type nativeImportIndex struct {
	ID       string    `json:"id"`
	Actor    string    `json:"actor"`
	Format   string    `json:"format"`
	Started  time.Time `json:"started"`
	Complete bool      `json:"complete,omitempty"`
}

type nativeImportClaim struct {
	Scope       domain.NodeRecoveryScope `json:"scope"`
	Certificate string                   `json:"certificate"`
	JobID       string                   `json:"jobId"`
}

func readNativeImportRecord[T any](row *mvccpb.KeyValue, limit int) (T, bool) {
	var out T
	if row == nil || row.Lease == 0 || row.CreateRevision <= 0 || row.ModRevision < row.CreateRevision || len(row.Value) == 0 || len(row.Value) > limit ||
		!validJSONUnicode(row.Value) || json.Unmarshal(row.Value, &out) != nil {
		return out, false
	}
	canonical, err := json.Marshal(out)
	return out, err == nil && bytes.Equal(canonical, row.Value)
}

func (q *NativeImportQueue) userChecks(scope domain.NodeRecoveryScope, fence domain.AuthFencePreconditions) ([]clientv3.Cmp, error) {
	if !validNativeImportScope(scope) || fence.TenantID != scope.TenantID || fence.AuthorityEpoch != q.store.writer.head.Epoch ||
		fence.FenceRevision == 0 || fence.EpochRevision == 0 || fence.FenceRevision > math.MaxInt64 || fence.EpochRevision > math.MaxInt64 {
		return nil, controller.ErrAuthorizationUnknown
	}
	request := controller.AtomicCommit{TenantID: scope.TenantID}
	return q.store.authConditions(keysFor(q.store.root, request, 0, ""), fence), nil
}

func (q *NativeImportQueue) nodeChecks(ctx context.Context, scope domain.NodeRecoveryScope, certificate string) ([]clientv3.Cmp, error) {
	digest, valid := strings.CutPrefix(certificate, "mtls:v1:")
	if !validNativeImportScope(scope) || !valid || !validDigest(digest) {
		return nil, nativeimport.ErrBrokerNotFound
	}
	if known, ok := q.principals[certificate]; ok {
		if known != scope {
			return nil, nativeimport.ErrBrokerNotFound
		}
		return nil, nil
	}
	record, checks, err := q.store.servedEnrollmentForCertificate(ctx, digest)
	if errors.Is(err, domain.ErrNodeEnrollmentDenied) || err == nil && (record.Scope != scope || record.CurrentCertificate.SHA256() != digest) {
		return nil, nativeimport.ErrBrokerNotFound
	}
	if err != nil {
		return nil, nativeimport.ErrBrokerUnavailable
	}
	return checks, nil
}

func (q *NativeImportQueue) NativeImportSources(ctx context.Context, scope domain.NodeRecoveryScope, fence domain.AuthFencePreconditions) ([]string, bool, error) {
	checks, err := q.userChecks(scope, fence)
	if err != nil {
		return nil, false, err
	}
	key := q.sourceKey(scope)
	response, err := q.store.txn(ctx).If(checks...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || response == nil {
		return nil, false, nativeimport.ErrBrokerUnavailable
	}
	if !response.Succeeded {
		return nil, false, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(response.Responses, 1)
	if err != nil {
		return nil, false, nativeimport.ErrBrokerUnavailable
	}
	if rows[0] == nil {
		return nil, false, nil
	}
	source, ok := readNativeImportHeartbeat(rows[0], scope)
	if !ok {
		return nil, false, nativeimport.ErrBrokerUnavailable
	}
	identity, err := q.nodeChecks(ctx, scope, source.Certificate)
	if errors.Is(err, nativeimport.ErrBrokerNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	checks = append(checks, identity...)
	result, err := q.store.txn(ctx).If(append(checks, recordCondition(key, rows[0]))...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || result == nil {
		return nil, false, nativeimport.ErrBrokerUnavailable
	}
	if !result.Succeeded {
		return nil, false, controller.ErrAuthorizationChanged
	}
	return source.Formats, true, nil
}

func readNativeImportHeartbeat(row *mvccpb.KeyValue, scope domain.NodeRecoveryScope) (nativeImportHeartbeat, bool) {
	value, ok := readNativeImportRecord[nativeImportHeartbeat](row, 4096)
	return value, ok && value.Scope == scope && validNativeImportFormats(value.Formats)
}

func (q *NativeImportQueue) newLease(ctx context.Context, lifetime time.Duration) (clientv3.LeaseID, error) {
	lease, err := q.store.client.Grant(ctx, int64(lifetime/time.Second))
	if err != nil || lease == nil || lease.ID == 0 {
		return 0, nativeimport.ErrBrokerUnavailable
	}
	return lease.ID, nil
}

func (q *NativeImportQueue) publishHeartbeat(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, formats []string, identity []clientv3.Cmp) error {
	key, sources := q.sourceKey(scope), q.prefix+"sources/"
	for range 3 {
		response, err := q.store.txn(ctx).If(identity...).Then(clientv3.OpGet(key)).Commit()
		if err != nil || response == nil || !response.Succeeded {
			return nativeimport.ErrBrokerUnavailable
		}
		rows, err := transactionReads(response.Responses, 1)
		if err != nil {
			return nativeimport.ErrBrokerUnavailable
		}
		var lease clientv3.LeaseID
		var guards []clientv3.Cmp
		if rows[0] != nil {
			prior, ok := readNativeImportHeartbeat(rows[0], scope)
			if !ok {
				return nativeimport.ErrBrokerUnavailable
			}
			if prior.Certificate == certificate {
				keepalive, err := q.store.client.KeepAliveOnce(ctx, clientv3.LeaseID(rows[0].Lease))
				if err == nil && keepalive != nil && keepalive.TTL > 0 {
					lease = clientv3.LeaseID(rows[0].Lease)
					if slices.Equal(prior.Formats, formats) {
						return nil
					}
				}
			}
		} else {
			count, err := q.store.txn(ctx).If(identity...).Then(clientv3.OpGet(sources, clientv3.WithPrefix(), clientv3.WithCountOnly())).Commit()
			if err != nil || count == nil || !count.Succeeded || count.Header == nil || len(count.Responses) != 1 || count.Responses[0].GetResponseRange() == nil ||
				count.Responses[0].GetResponseRange().Count >= nativeimport.MaxNodes {
				return nativeimport.ErrBrokerUnavailable
			}
			guards = append(guards, clientv3.Compare(clientv3.ModRevision(sources), "<", count.Header.Revision+1).WithPrefix())
		}
		if lease == 0 {
			lease, err = q.newLease(ctx, nativeimport.SourceLifetime)
			if err != nil {
				return err
			}
		}
		raw, _ := json.Marshal(nativeImportHeartbeat{Scope: scope, Certificate: certificate, Formats: formats})
		guards = append(guards, identity...)
		guards = append(guards, recordCondition(key, rows[0]))
		written, err := q.store.txn(ctx).If(guards...).Then(clientv3.OpPut(key, string(raw), clientv3.WithLease(lease))).Commit()
		if err != nil || written == nil {
			return nativeimport.ErrBrokerUnavailable
		}
		if written.Succeeded {
			return nil
		}
	}
	return nativeimport.ErrBrokerUnavailable
}
