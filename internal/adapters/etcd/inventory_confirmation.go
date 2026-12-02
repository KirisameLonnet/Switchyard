package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const MaxInventoryConfirmationRecord = 16 << 10

var ErrInventoryConfirmationConflict = errors.New("interface confirmation request or revision conflicts")

type inventoryConfirmationKeys struct{ current, generation, history, operations string }

func inventoryInterfaceConfirmationKeys(root string, ref domain.InventoryInterfaceReference) inventoryConfirmationKeys {
	scope := ref.Scope
	base := root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) + "/namespaces/" + component(scope.NamespaceID) + "/interface-confirmations/" +
		component(scope.IngressPointID) + "/" + component(string(ref.Source.Kind)) + "/" + component(ref.Source.NativeKey) + "/" + component(ref.InterfaceID)
	return inventoryConfirmationKeys{base + "/current", base + "/generation", base + "/revisions/", base + "/operations/"}
}

func (k inventoryConfirmationKeys) operation(actor, operation string) string {
	return k.operations + component(actor) + "/" + component(operation)
}
func (k inventoryConfirmationKeys) revision(n uint64) string {
	return k.history + strconv.FormatUint(n, 10)
}
func confirmationGeneration(c domain.InventoryInterfaceConfirmation, raw []byte) string {
	return strconv.FormatUint(c.Revision, 10) + ":" + digestBytes(raw)
}

type inventoryConfirmationOperation struct {
	RequestSHA256 string                                `json:"requestSha256"`
	Confirmation  domain.InventoryInterfaceConfirmation `json:"confirmation"`
}

func validInventoryConfirmationReceipt(row *mvccpb.KeyValue, c domain.InventoryInterfaceConfirmation, revision int64) bool {
	var receipt inventoryConfirmationOperation
	if !immutableKV(row) || !durableAuthRecord(row, MaxInventoryConfirmationRecord) || row.ModRevision != revision || decode(row.Value, &receipt) != nil || receipt.Confirmation != c {
		return false
	}
	raw, _ := json.Marshal(receipt)
	request, _ := json.Marshal(domain.InventoryConfirmationRequest{Reference: c.Reference, OperationID: c.OperationID, ExpectedRevision: c.Revision - 1, ObservationSHA256: c.ObservationSHA256})
	return bytes.Equal(raw, row.Value) && receipt.RequestSHA256 == digestBytes(request)
}

type inventoryConfirmationRead struct {
	confirmation *domain.InventoryInterfaceConfirmation
	conditions   []clientv3.Cmp
}

func decodeInventoryInterfaceConfirmation(current, generation, history *mvccpb.KeyValue, ref domain.InventoryInterfaceReference) (domain.InventoryInterfaceConfirmation, error) {
	var c domain.InventoryInterfaceConfirmation
	if !durableAuthRecord(current, MaxInventoryConfirmationRecord) || !durableAuthRecord(generation, 128) || !durableAuthRecord(history, MaxInventoryConfirmationRecord) || !immutableKV(history) ||
		current.ModRevision != generation.ModRevision || current.ModRevision != history.ModRevision || !bytes.Equal(current.Value, history.Value) ||
		decode(current.Value, &c) != nil || !c.Valid() || c.Reference != ref || confirmationGeneration(c, current.Value) != string(generation.Value) {
		return c, ErrInventoryState
	}
	canonical, err := json.Marshal(c)
	if err != nil || !bytes.Equal(canonical, current.Value) {
		return c, ErrInventoryState
	}
	return c, nil
}

func (s *Store) readInventoryInterfaceConfirmation(ctx context.Context, ref domain.InventoryInterfaceReference) (inventoryConfirmationRead, error) {
	var empty inventoryConfirmationRead
	keys := inventoryInterfaceConfirmationKeys(s.root, ref)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(keys.current), clientv3.OpGet(keys.generation), clientv3.OpGet(keys.history, clientv3.WithPrefix(), clientv3.WithLimit(1), clientv3.WithKeysOnly()), clientv3.OpGet(keys.operations, clientv3.WithPrefix(), clientv3.WithLimit(1), clientv3.WithKeysOnly())).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, 4)
	if err != nil {
		return empty, err
	}
	conditions := []clientv3.Cmp{recordCondition(keys.current, rows[0]), recordCondition(keys.generation, rows[1])}
	if rows[0] == nil {
		if rows[1] != nil || rows[2] != nil || rows[3] != nil {
			return empty, ErrInventoryState
		}
		conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.history), "=", 0).WithPrefix())
		conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.operations), "=", 0).WithPrefix())
		return inventoryConfirmationRead{conditions: conditions}, nil
	}
	var header domain.InventoryInterfaceConfirmation
	if decode(rows[0].Value, &header) != nil || !header.Valid() || rows[2] == nil {
		return empty, ErrInventoryState
	}
	past, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.revision(header.Revision)), clientv3.OpGet(keys.operation(header.ActorID, header.OperationID))).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !past.Succeeded {
		return empty, errInventoryCAS
	}
	history, err := transactionReads(past.Responses, 2)
	if err != nil {
		return empty, err
	}
	c, err := decodeInventoryInterfaceConfirmation(rows[0], rows[1], history[0], ref)
	if err != nil {
		return empty, err
	}
	if !validInventoryConfirmationReceipt(history[1], c, rows[0].ModRevision) {
		return empty, ErrInventoryState
	}
	if c.AuthorityID != s.writer.head.AuthorityID || c.AuthorityGeneration > s.writer.head.Generation || c.AuthorityGeneration == s.writer.head.Generation && c.AuthorityEpoch != s.writer.head.Epoch {
		return empty, ErrInventoryState
	}
	conditions = append(conditions, recordCondition(keys.revision(c.Revision), history[0]))
	conditions = append(conditions, recordCondition(keys.operation(c.ActorID, c.OperationID), history[1]))
	return inventoryConfirmationRead{confirmation: &c, conditions: conditions}, nil
}

func inventoryConfirmationObservation(stream inventoryStream, head WriterHead) domain.InventoryObservationView {
	view := domain.InventoryObservationView{Freshness: domain.InventoryUnknown}
	if stream.current == nil {
		return view
	}
	view.LastObservation = &stream.last
	view.Freshness = domain.InventoryStale
	if stream.nodeBoot.BootID == stream.last.Observation.BootID && inventoryActiveEpoch(stream.last.Observation, head) && stream.last.Observation.FreshAt(time.Now()) {
		view.Freshness = domain.InventoryFresh
	}
	return view
}

// ConfirmInventoryInterface is an operator-only action: its actor is the
// independently pinned writer certificate, never a request field. Public
// browser/machine callers cannot invoke it through an inventory read grant.
func (s *Store) ConfirmInventoryInterface(ctx context.Context, raw []byte) (domain.InventoryInterfaceConfirmation, error) {
	var empty domain.InventoryInterfaceConfirmation
	var request domain.InventoryConfirmationRequest
	if s == nil || s.writer == nil || ctx == nil || len(raw) == 0 || len(raw) > MaxInventoryConfirmationRecord || decode(raw, &request) != nil || !request.Valid() || request.ExpectedRevision >= math.MaxInt64 || !validDigest(s.writer.writerCertificateDigest) {
		return empty, controller.ErrInvalidRequest
	}
	actor := "mtls:v1:" + s.writer.writerCertificateDigest
	return s.confirmInventoryInterface(ctx, request, actor, nil)
}

func (s *Store) ConfirmAuthorizedInventoryInterface(ctx context.Context, request domain.InventoryConfirmationRequest, actor string, fence domain.AuthFencePreconditions) (domain.InventoryInterfaceConfirmation, error) {
	if s == nil || s.writer == nil || ctx == nil || !request.Valid() || !sandboxNodeID(actor) {
		return domain.InventoryInterfaceConfirmation{}, controller.ErrInvalidRequest
	}
	return s.confirmInventoryInterface(ctx, request, actor, &fence)
}

func (s *Store) confirmationAuthorization(ctx context.Context, request domain.InventoryConfirmationRequest, actor string, fence *domain.AuthFencePreconditions) ([]clientv3.Cmp, error) {
	if fence == nil {
		return nil, nil
	}
	if fence.TenantID != request.Reference.Scope.TenantID || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 || fence.EpochRevision == 0 || fence.FenceRevision > math.MaxInt64 || fence.EpochRevision > math.MaxInt64 {
		return nil, controller.ErrAuthorizationUnknown
	}
	use := controller.AtomicCommit{TenantID: fence.TenantID, ResourceID: request.Reference.Scope.NodeID, ActorID: actor, AuthorizationFence: *fence}
	keys := keysFor(s.root, use, 0, "")
	checks := s.authConditions(keys, *fence)
	reply, err := s.txn(ctx).If(checks...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return nil, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil || !validFence(rows[0], rows[1], use) {
		return nil, controller.ErrAuthorizationUnknown
	}
	return checks, nil
}

func (s *Store) confirmInventoryInterface(ctx context.Context, request domain.InventoryConfirmationRequest, actor string, fence *domain.AuthFencePreconditions) (domain.InventoryInterfaceConfirmation, error) {
	var empty domain.InventoryInterfaceConfirmation
	canonical, _ := json.Marshal(request)
	requestHash := digestBytes(canonical)
	opKey := inventoryInterfaceConfirmationKeys(s.root, request.Reference).operation(actor, request.OperationID)
	for range 3 {
		authorization, err := s.confirmationAuthorization(ctx, request, actor, fence)
		if err != nil {
			return empty, err
		}
		signer, identityChecks, err := s.activeInventorySigner(ctx, request.Reference.Scope.NodeRecoveryScope)
		if err != nil {
			if errors.Is(err, domain.ErrNodeEnrollmentDenied) {
				return empty, controller.ErrInvalidRequest
			}
			return empty, err
		}
		stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, request.Reference.Scope, request.Reference.Source), request.Reference.Scope, request.Reference.Source, signer)
		if errors.Is(err, errInventoryCAS) {
			continue
		}
		if err != nil {
			return empty, err
		}
		current, err := s.readInventoryInterfaceConfirmation(ctx, request.Reference)
		if errors.Is(err, errInventoryCAS) {
			continue
		}
		if err != nil {
			return empty, err
		}
		operation, err := s.txn(ctx).Then(clientv3.OpGet(opKey)).Commit()
		if err != nil {
			return empty, controller.ErrOutcomeUnknown
		}
		rows, err := transactionReads(operation.Responses, 1)
		if err != nil {
			return empty, err
		}
		conditions := append(stream.conditions, current.conditions...)
		conditions = append(conditions, identityChecks...)
		conditions = append(conditions, authorization...)
		conditions = append(conditions, recordCondition(opKey, rows[0]))
		if rows[0] != nil {
			var previous inventoryConfirmationOperation
			if !immutableKV(rows[0]) || !durableAuthRecord(rows[0], MaxInventoryConfirmationRecord) || decode(rows[0].Value, &previous) != nil || !previous.Confirmation.Valid() || !validDigest(previous.RequestSHA256) {
				return empty, ErrInventoryState
			}
			stored, _ := json.Marshal(previous)
			if !bytes.Equal(stored, rows[0].Value) {
				return empty, ErrInventoryState
			}
			if previous.RequestSHA256 != requestHash {
				return empty, ErrInventoryConfirmationConflict
			}
			c := previous.Confirmation
			if c.ActorID != actor || c.OperationID != request.OperationID || c.Reference != request.Reference || c.Revision != request.ExpectedRevision+1 || c.ObservationSHA256 != request.ObservationSHA256 || c.AuthorityID != s.writer.head.AuthorityID || c.AuthorityGeneration > s.writer.head.Generation || c.AuthorityGeneration == s.writer.head.Generation && c.AuthorityEpoch != s.writer.head.Epoch {
				return empty, ErrInventoryState
			}
			if current.confirmation == nil || current.confirmation.Revision < c.Revision {
				return empty, ErrInventoryState
			}
			historyKey := inventoryInterfaceConfirmationKeys(s.root, request.Reference).revision(c.Revision)
			checked, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(historyKey)).Commit()
			if err != nil {
				return empty, controller.ErrOutcomeUnknown
			}
			if !checked.Succeeded {
				continue
			}
			history, err := transactionReads(checked.Responses, 1)
			encoded, _ := json.Marshal(c)
			if err != nil || !immutableKV(history[0]) || !durableAuthRecord(history[0], MaxInventoryConfirmationRecord) || history[0].ModRevision != rows[0].ModRevision || !bytes.Equal(encoded, history[0].Value) {
				return empty, ErrInventoryState
			}
			return c, nil
		}
		revision := uint64(0)
		if current.confirmation != nil {
			revision = current.confirmation.Revision
		}
		if revision != request.ExpectedRevision {
			return empty, ErrInventoryConfirmationConflict
		}
		view := inventoryConfirmationObservation(stream, s.writer.head)
		if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
			return empty, domain.ErrInventoryConfirmation
		}
		c, err := domain.BuildInventoryInterfaceConfirmation(request, stream.last, actor, revision+1, time.Now())
		if err != nil {
			return empty, err
		}
		encoded, _ := json.Marshal(c)
		receipt, _ := json.Marshal(inventoryConfirmationOperation{requestHash, c})
		if len(encoded) > MaxInventoryConfirmationRecord || len(receipt) > MaxInventoryConfirmationRecord {
			return empty, controller.ErrInvalidRequest
		}
		keys := inventoryInterfaceConfirmationKeys(s.root, request.Reference)
		conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.revision(c.Revision)), "=", 0))
		written, err := s.txn(ctx).If(conditions...).Then(clientv3.OpPut(keys.current, string(encoded)), clientv3.OpPut(keys.generation, confirmationGeneration(c, encoded)), clientv3.OpPut(keys.revision(c.Revision), string(encoded)), clientv3.OpPut(opKey, string(receipt))).Commit()
		if err != nil {
			return empty, controller.ErrOutcomeUnknown
		}
		if !written.Succeeded {
			continue
		}
		return c, nil
	}
	if _, err := s.confirmationAuthorization(ctx, request, actor, fence); err != nil {
		return empty, err
	}
	return empty, ErrInventoryConfirmationConflict
}

// LookupOperatorInventoryInterfaceIdentity returns the current assessment to
// the private operator CLI. Public reads use the fenced catalogue transaction.
func (s *Store) LookupOperatorInventoryInterfaceIdentity(ctx context.Context, ref domain.InventoryInterfaceReference) (domain.InventoryInterfaceIdentityView, error) {
	var empty domain.InventoryInterfaceIdentityView
	if s == nil || s.writer == nil || ctx == nil || !ref.Valid() {
		return empty, controller.ErrInvalidRequest
	}
	for range 3 {
		signer, identityChecks, err := s.activeInventorySigner(ctx, ref.Scope.NodeRecoveryScope)
		if err != nil {
			if errors.Is(err, domain.ErrNodeEnrollmentDenied) {
				return empty, controller.ErrInvalidRequest
			}
			return empty, err
		}
		stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, ref.Scope, ref.Source), ref.Scope, ref.Source, signer)
		if errors.Is(err, errInventoryCAS) {
			continue
		}
		if err != nil {
			return empty, err
		}
		current, err := s.readInventoryInterfaceConfirmation(ctx, ref)
		if errors.Is(err, errInventoryCAS) {
			continue
		}
		if err != nil {
			return empty, err
		}
		checks := append(stream.conditions, current.conditions...)
		checks = append(checks, identityChecks...)
		checked, err := s.txn(ctx).If(checks...).Then(clientv3.OpGet(inventoryInterfaceConfirmationKeys(s.root, ref).current)).Commit()
		if err != nil {
			return empty, controller.ErrOutcomeUnknown
		}
		if !checked.Succeeded {
			continue
		}
		return domain.AssessInventoryInterfaceIdentity(ref, inventoryConfirmationObservation(stream, s.writer.head), current.confirmation, time.Now())
	}
	return empty, ErrInventoryState
}
