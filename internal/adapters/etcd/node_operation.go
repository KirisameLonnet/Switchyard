package etcd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// This protocol is sandbox-only. The synthetic records are not authenticated
// receipts, an agent takeover, a production authorization or a recovery-safe
// trust root. Store's only exported constructor remains fail-closed.
var errNodeCASInvalid = errors.New("invalid sandbox node transition")
var errNodeCASConflict = errors.New("sandbox node transition conflict")
var errNodeCASUnknown = errors.New("sandbox node transition outcome unknown")

// This bounds processing after the response has been received. The injected
// etcd client does not expose its gRPC receive limit here, so it does not bound
// network reception or allocations in the client. Production remains disabled.
const maxSandboxNodeRecordBytes = 64 << 10

type sandboxNodeIdentity struct {
	Identity domain.NodeOperationIdentity `json:"identity"`
}

type sandboxNodeState struct {
	Operation domain.NodeOperation `json:"operation"`
}

type sandboxNodeFence struct {
	TenantID          string `json:"tenant_id"`
	NodeID            string `json:"node_id"`
	AuthorityEpoch    string `json:"authority_epoch"`
	NodeFence         uint64 `json:"node_fence"`
	Acknowledged      bool   `json:"acknowledged"`
	ConfirmedRevision uint64 `json:"confirmed_revision"`
}

type sandboxNodeTarget struct {
	TenantID       string `json:"tenant_id"`
	NodeID         string `json:"node_id"`
	OperationID    string `json:"operation_id"`
	TargetRevision uint64 `json:"target_revision"`
	PlanHash       string `json:"plan_hash"`
}

type sandboxNodeEventRecord struct {
	EventID string               `json:"event_id"`
	Digest  string               `json:"digest"`
	Before  domain.NodeOperation `json:"before"`
	After   domain.NodeOperation `json:"after"`
}

// sandboxNodeRequest carries observed state revisions. Revisions are exact
// compare preconditions, not an independently trusted epoch.
type sandboxNodeRequest struct {
	Before               domain.NodeOperation
	StateCreateRevision  int64
	StateModRevision     int64
	FenceCreateRevision  int64
	FenceModRevision     int64
	TargetCreateRevision int64
	TargetModRevision    int64
	Event                domain.NodeOperationEvent
	EventID              string
	ActorID              string
	ResourceID           string
	Auth                 domain.AuthFencePreconditions
}

type sandboxNodeResult struct {
	After  domain.NodeOperation
	Replay bool
}

type sandboxNodeKeys struct{ identity, state, fence, target, event string }

func nodeKeys(root string, r sandboxNodeRequest) sandboxNodeKeys {
	identity := r.Before.Identity
	tenant := root + "/tenants/" + component(identity.TenantID)
	operation := tenant + "/node-operations/" + component(identity.OperationID)
	node := tenant + "/nodes/" + component(identity.NodeID)
	return sandboxNodeKeys{identity: operation + "/identity", state: operation + "/state", event: operation + "/events/" + component(r.EventID), fence: node + "/fence", target: node + "/target"}
}

func sandboxNodeID(s string) bool {
	if s == "" || len(s) > 1024 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func sandboxNodeDigest(r sandboxNodeRequest) (string, error) {
	// Auth fence revisions are deliberately not in the digest: a replay may
	// use a fresh grant, which is independently checked at the read boundary.
	v := struct {
		Domain       string                    `json:"domain"`
		Before       domain.NodeOperation      `json:"before"`
		Create       int64                     `json:"create"`
		Mod          int64                     `json:"mod"`
		FenceCreate  int64                     `json:"fence_create"`
		FenceMod     int64                     `json:"fence_mod"`
		TargetCreate int64                     `json:"target_create"`
		TargetMod    int64                     `json:"target_mod"`
		Event        domain.NodeOperationEvent `json:"event"`
		Actor        string                    `json:"actor"`
		Resource     string                    `json:"resource"`
	}{"switchyard.sandbox.node-event.v1", r.Before, r.StateCreateRevision, r.StateModRevision, r.FenceCreateRevision, r.FenceModRevision, r.TargetCreateRevision, r.TargetModRevision, r.Event, r.ActorID, r.ResourceID}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// sandboxApplyNodeEvent re-derives the proposal from the authority snapshot;
// callers cannot supply an After value. The synthetic active auth fence and
// acknowledged node fence are only fixtures and are not proof of real grants
// or node fencing. A successful replay is returned only while its exact After
// is still current; later-state retries remain unknown until a future history
// validation protocol exists. No side effect outside etcd is executed.
func (s *Store) sandboxApplyNodeEvent(ctx context.Context, r sandboxNodeRequest) (sandboxNodeResult, error) {
	if s == nil || !s.sandbox || s.client == nil || s.root == "" {
		return sandboxNodeResult{}, ErrIndependentEpochRequired
	}
	if ctx == nil || !sandboxNodeID(r.EventID) || !sandboxNodeID(r.ActorID) || !sandboxNodeID(r.ResourceID) || r.StateCreateRevision <= 0 || r.StateModRevision < r.StateCreateRevision || r.FenceCreateRevision <= 0 || r.FenceModRevision < r.FenceCreateRevision || r.TargetCreateRevision <= 0 || r.TargetModRevision < r.TargetCreateRevision || r.Auth.TenantID != r.Before.Identity.TenantID || r.Auth.FenceRevision == 0 || r.Auth.EpochRevision == 0 || r.Auth.FenceRevision > math.MaxInt64 || r.Auth.EpochRevision > math.MaxInt64 || r.Auth.AuthorityEpoch != r.Before.Identity.AuthorityEpoch {
		return sandboxNodeResult{}, errNodeCASInvalid
	}
	// Confirmation needs authenticated readback and an atomic watermark update,
	// neither of which exists in this sandbox slice.
	if r.Event.Kind == domain.NodeVerified {
		return sandboxNodeResult{}, errNodeCASInvalid
	}
	// Validate syntax and derive the transition before any request; it is
	// recomputed from the authoritative record below before a write.
	if _, err := controller.ProposeNodeOperation(r.Before, r.Event); err != nil {
		return sandboxNodeResult{}, errNodeCASInvalid
	}
	digest, err := sandboxNodeDigest(r)
	if err != nil {
		return sandboxNodeResult{}, errNodeCASInvalid
	}
	keys := nodeKeys(s.root, r)
	authRequest := controller.AtomicCommit{TenantID: r.Before.Identity.TenantID, ActorID: r.ActorID, ResourceID: r.ResourceID, AuthorizationFence: r.Auth}
	authKeys := keysFor(s.root, authRequest, 0, "")
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		result, err := s.client.Txn(ctx).If(authConditions(authKeys, r.Auth)...).Then(
			clientv3.OpGet(authKeys.fence), clientv3.OpGet(authKeys.epoch), clientv3.OpGet(keys.identity), clientv3.OpGet(keys.state), clientv3.OpGet(keys.fence), clientv3.OpGet(keys.target), clientv3.OpGet(keys.event),
		).Commit()
		if err != nil {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		if !result.Succeeded {
			return sandboxNodeResult{}, controller.ErrAuthorizationChanged
		}
		rows, err := transactionReads(result.Responses, 7)
		if err != nil {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		for _, row := range rows {
			if row != nil && len(row.Value) > maxSandboxNodeRecordBytes {
				return sandboxNodeResult{}, errNodeCASUnknown
			}
		}
		if !validFence(rows[0], rows[1], authRequest) {
			return sandboxNodeResult{}, controller.ErrAuthorizationChanged
		}
		if !immutableKV(rows[2]) || rows[3] == nil || rows[4] == nil || rows[5] == nil {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		if rows[2].CreateRevision != r.StateCreateRevision || rows[4].CreateRevision != r.FenceCreateRevision || rows[4].ModRevision != r.FenceModRevision || rows[5].CreateRevision != r.TargetCreateRevision || rows[5].ModRevision != r.TargetModRevision {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		var identity sandboxNodeIdentity
		var state sandboxNodeState
		var fence sandboxNodeFence
		var target sandboxNodeTarget
		if decode(rows[2].Value, &identity) != nil || decode(rows[3].Value, &state) != nil || decode(rows[4].Value, &fence) != nil || decode(rows[5].Value, &target) != nil {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		id := r.Before.Identity
		if identity.Identity != id || state.Operation.Identity != id || fence.TenantID != id.TenantID || fence.NodeID != id.NodeID || fence.AuthorityEpoch != id.AuthorityEpoch || fence.NodeFence != id.NodeFence || !fence.Acknowledged || fence.ConfirmedRevision != id.ExpectedCurrentRevision || target.TenantID != id.TenantID || target.NodeID != id.NodeID || target.OperationID != id.OperationID || target.TargetRevision != id.TargetRevision || target.PlanHash != id.PlanHash {
			return sandboxNodeResult{}, errNodeCASConflict
		}
		if rows[3].CreateRevision != r.StateCreateRevision {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		if rows[6] != nil {
			var event sandboxNodeEventRecord
			if !immutableKV(rows[6]) || decode(rows[6].Value, &event) != nil || event.EventID != r.EventID {
				return sandboxNodeResult{}, errNodeCASUnknown
			}
			if event.Digest != digest {
				return sandboxNodeResult{}, errNodeCASConflict
			}
			proposal, err := controller.ProposeNodeOperation(event.Before, r.Event)
			if err != nil || event.Before != r.Before || proposal.AlreadyConfirmed || proposal.After != event.After || event.After != state.Operation || rows[3].ModRevision != rows[6].CreateRevision {
				return sandboxNodeResult{}, errNodeCASUnknown
			}
			if ctx.Err() != nil {
				return sandboxNodeResult{}, errNodeCASUnknown
			}
			return sandboxNodeResult{After: event.After, Replay: true}, nil
		}
		if rows[3].ModRevision != r.StateModRevision || state.Operation != r.Before {
			return sandboxNodeResult{}, errNodeCASConflict
		}
		if attempt != 0 {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		proposal, err := controller.ProposeNodeOperation(state.Operation, r.Event)
		if err != nil || proposal.AlreadyConfirmed {
			return sandboxNodeResult{}, errNodeCASInvalid
		}
		next, err := json.Marshal(sandboxNodeState{Operation: proposal.After})
		if err != nil {
			return sandboxNodeResult{}, errNodeCASInvalid
		}
		entry, err := json.Marshal(sandboxNodeEventRecord{EventID: r.EventID, Digest: digest, Before: state.Operation, After: proposal.After})
		if err != nil {
			return sandboxNodeResult{}, errNodeCASInvalid
		}
		conditions := append(authConditions(authKeys, r.Auth), clientv3.Compare(clientv3.Version(keys.event), "=", 0))
		for i, key := range []string{keys.identity, keys.state, keys.fence, keys.target} {
			kv := rows[i+2]
			conditions = append(conditions, clientv3.Compare(clientv3.CreateRevision(key), "=", kv.CreateRevision), clientv3.Compare(clientv3.ModRevision(key), "=", kv.ModRevision), clientv3.Compare(clientv3.Value(key), "=", string(kv.Value)))
		}
		written, err := s.client.Txn(ctx).If(conditions...).Then(clientv3.OpPut(keys.state, string(next)), clientv3.OpPut(keys.event, string(entry))).Commit()
		if err != nil {
			return sandboxNodeResult{}, errNodeCASUnknown
		}
		if written.Succeeded {
			return sandboxNodeResult{After: proposal.After}, nil
		}
		// Re-read once only; never issue a second write on an altered snapshot.
		if attempt == 0 {
			continue
		}
		return sandboxNodeResult{}, errNodeCASUnknown
	}
	return sandboxNodeResult{}, errNodeCASUnknown
}
