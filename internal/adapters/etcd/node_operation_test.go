package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func seedSandboxNode(t *testing.T, c *clientv3.Client, root, tenant string) sandboxNodeRequest {
	t.Helper()
	grant := seedGrant(t, c, root, tenant)
	id := domain.NodeOperationIdentity{TenantID: tenant, NodeID: "node", OperationID: "operation", AuthorityEpoch: "epoch-1", NodeFence: 1, TargetRevision: 1, PlanHash: strings.Repeat("a", 64)}
	before := domain.NodeOperation{Identity: id, Phase: domain.NodeOperationQueued}
	r := sandboxNodeRequest{Before: before, Event: domain.NodeOperationEvent{Identity: id, Kind: domain.NodeStartPreparing}, EventID: "event-1", ActorID: "actor", ResourceID: "policy", Auth: domain.AuthFencePreconditions{TenantID: tenant, AuthorityEpoch: "epoch-1", FenceRevision: grant.Fence.Revision, EpochRevision: grant.Epoch.Revision}}
	keys := nodeKeys(root, r)
	values := []any{
		sandboxNodeIdentity{Identity: id},
		sandboxNodeState{Operation: before},
		sandboxNodeFence{TenantID: tenant, NodeID: id.NodeID, AuthorityEpoch: id.AuthorityEpoch, NodeFence: id.NodeFence, Acknowledged: true},
		sandboxNodeTarget{TenantID: tenant, NodeID: id.NodeID, OperationID: id.OperationID, TargetRevision: id.TargetRevision, PlanHash: id.PlanHash},
	}
	ops := make([]clientv3.Op, 0, len(values))
	for i, key := range []string{keys.identity, keys.state, keys.fence, keys.target} {
		value, err := json.Marshal(values[i])
		if err != nil {
			t.Fatal(err)
		}
		ops = append(ops, clientv3.OpPut(key, string(value)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.Txn(ctx).Then(ops...).Commit()
	if err != nil {
		t.Fatal(err)
	}
	r.StateCreateRevision, r.StateModRevision = res.Header.Revision, res.Header.Revision
	r.FenceCreateRevision, r.FenceModRevision = res.Header.Revision, res.Header.Revision
	r.TargetCreateRevision, r.TargetModRevision = res.Header.Revision, res.Header.Revision
	return r
}

func nodeApply(s *Store, r sandboxNodeRequest) (sandboxNodeResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.sandboxApplyNodeEvent(ctx, r)
}

func TestNodeCASDisabledWithoutSandbox(t *testing.T) {
	for _, store := range []*Store{nil, {}, {sandbox: true}} {
		if got, err := nodeApply(store, sandboxNodeRequest{}); !errors.Is(err, ErrIndependentEpochRequired) || got != (sandboxNodeResult{}) {
			t.Fatalf("non-sandbox enabled: %+v %v", got, err)
		}
	}
}

func TestNodeCASConcurrentRetryAndTenantIsolation(t *testing.T) {
	c := sandboxEtcd(t)
	root := "/node-cas"
	s := &Store{client: c, root: root, sandbox: true}
	a, b := seedSandboxNode(t, c, root, "tenant-a"), seedSandboxNode(t, c, root, "tenant-b")
	var wg sync.WaitGroup
	results := make(chan sandboxNodeResult, 16)
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); result, err := nodeApply(s, a); results <- result; errs <- err }()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent same-event retry: %v", err)
		}
	}
	newWrites := 0
	for result := range results {
		if result.After.Phase != domain.NodeOperationPreparing {
			t.Fatalf("bad result: %+v", result)
		}
		if !result.Replay {
			newWrites++
		}
	}
	if newWrites != 1 {
		t.Fatalf("expected one new write: %d", newWrites)
	}
	if got, err := nodeApply(s, b); err != nil || got.Replay || got.After.Identity.TenantID != "tenant-b" {
		t.Fatalf("other tenant: %+v %v", got, err)
	}
	// This slice does not establish verified readback or update a watermark.
	verified := b
	verified.Before.Phase = domain.NodeOperationVerifying
	verified.Event.Kind = domain.NodeVerified
	verified.Event.VerificationDigest = strings.Repeat("b", 64)
	if got, err := nodeApply(s, verified); !errors.Is(err, errNodeCASInvalid) || got != (sandboxNodeResult{}) {
		t.Fatalf("unsupported confirmation accepted: %+v %v", got, err)
	}
	changed := a
	changed.ActorID = "other"
	if got, err := nodeApply(s, changed); !errors.Is(err, errNodeCASConflict) || got != (sandboxNodeResult{}) {
		t.Fatalf("conflicting replay accepted: %+v %v", got, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	keys := nodeKeys(root, a)
	entries, err := c.Get(ctx, strings.TrimSuffix(keys.event, component(a.EventID)), clientv3.WithPrefix())
	if err != nil || len(entries.Kvs) != 1 {
		t.Fatalf("duplicate event log: %v", err)
	}
}

func TestNodeCASMissingChangedAndRecreatedAuthorityFailClosed(t *testing.T) {
	c := sandboxEtcd(t)
	root := "/node-stale"
	s := &Store{client: c, root: root, sandbox: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, kind := range []string{"identity rewrite", "state recreate", "state oversized", "fence change", "target change", "auth change"} {
		t.Run(kind, func(t *testing.T) {
			r := seedSandboxNode(t, c, root, kind)
			keys := nodeKeys(root, r)
			key := keys.identity
			switch kind {
			case "state recreate", "state oversized":
				key = keys.state
			case "fence change":
				key = keys.fence
			case "target change":
				key = keys.target
			case "auth change":
				key = keysFor(root, controller.AtomicCommit{TenantID: r.Before.Identity.TenantID}, 0, "").fence
			}
			prior, err := c.Get(ctx, key)
			if err != nil || len(prior.Kvs) != 1 {
				t.Fatal("missing fixture")
			}
			if kind == "state recreate" {
				if _, err = c.Delete(ctx, key); err != nil {
					t.Fatal(err)
				}
			}
			// Identical bytes with a new revision must not authorize stale state.
			value := string(prior.Kvs[0].Value)
			if kind == "state oversized" {
				value = strings.Repeat("x", maxSandboxNodeRecordBytes+1)
			}
			if _, err = c.Put(ctx, key, value); err != nil {
				t.Fatal(err)
			}
			if got, err := nodeApply(s, r); err == nil || got != (sandboxNodeResult{}) {
				t.Fatalf("changed record accepted: %+v %v", got, err)
			}
		})
	}
}

func TestNodeCASLostResponseAndHistory(t *testing.T) {
	var drop atomic.Bool
	intercept := func(ctx context.Context, method string, request, reply any, connection *grpc.ClientConn, invoke grpc.UnaryInvoker, options ...grpc.CallOption) error {
		err := invoke(ctx, method, request, reply, connection, options...)
		if err == nil && method == "/etcdserverpb.KV/Txn" {
			req, ok := request.(*etcdserverpb.TxnRequest)
			res, rok := reply.(*etcdserverpb.TxnResponse)
			if ok && rok && len(req.Success) == 2 && req.Success[0].GetRequestPut() != nil && res.Succeeded && drop.CompareAndSwap(true, false) {
				return status.Error(codes.Unavailable, "synthetic lost response")
			}
		}
		return err
	}
	c := sandboxEtcd(t, intercept)
	root := "/node-lost"
	s := &Store{client: c, root: root, sandbox: true}
	r := seedSandboxNode(t, c, root, "tenant")
	drop.Store(true)
	if got, err := nodeApply(s, r); !errors.Is(err, errNodeCASUnknown) || got != (sandboxNodeResult{}) || drop.Load() {
		t.Fatalf("lost response not unknown: %+v %v", got, err)
	}
	got, err := nodeApply(s, r)
	if err != nil || !got.Replay || got.After.Phase != domain.NodeOperationPreparing {
		t.Fatalf("exact retry: %+v %v", got, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	keys := nodeKeys(root, r)
	event, err := c.Get(ctx, keys.event)
	if err != nil || len(event.Kvs) != 1 {
		t.Fatal("missing event")
	}
	if _, err = c.Put(ctx, keys.event, string(event.Kvs[0].Value)); err != nil {
		t.Fatal(err)
	}
	if got, err = nodeApply(s, r); !errors.Is(err, errNodeCASUnknown) || got != (sandboxNodeResult{}) {
		t.Fatalf("rewritten event accepted: %+v %v", got, err)
	}
}

func TestNodeCASOversizedAuthorizationFailsClosed(t *testing.T) {
	c := sandboxEtcd(t)
	root := "/node-auth-bound"
	s := &Store{client: c, root: root, sandbox: true}
	r := seedSandboxNode(t, c, root, "tenant")
	authKeys := keysFor(root, controller.AtomicCommit{TenantID: r.Before.Identity.TenantID}, 0, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := c.Put(ctx, authKeys.fence, strings.Repeat("x", maxSandboxNodeRecordBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	// Pin the new revision so this exercises the response-size check rather
	// than only the stale-fence compare.
	r.Auth.FenceRevision = uint64(result.Header.Revision)
	if got, err := nodeApply(s, r); !errors.Is(err, errNodeCASUnknown) || got != (sandboxNodeResult{}) {
		t.Fatalf("oversized authorization record accepted: %+v %v", got, err)
	}
	if event, err := c.Get(ctx, nodeKeys(root, r).event); err != nil || len(event.Kvs) != 0 {
		t.Fatalf("oversized authorization wrote an event: %v", err)
	}
}

func TestNodeCASAuthorityChangesBetweenReadAndWrite(t *testing.T) {
	var armed atomic.Bool
	seen := make(chan struct{}, 1)
	resume := make(chan struct{})
	intercept := func(ctx context.Context, method string, request, reply any, connection *grpc.ClientConn, invoke grpc.UnaryInvoker, options ...grpc.CallOption) error {
		err := invoke(ctx, method, request, reply, connection, options...)
		if err == nil && method == "/etcdserverpb.KV/Txn" {
			req, ok := request.(*etcdserverpb.TxnRequest)
			res, rok := reply.(*etcdserverpb.TxnResponse)
			if ok && rok && len(req.Success) == 7 && req.Success[0].GetRequestRange() != nil && res.Succeeded && armed.CompareAndSwap(true, false) {
				seen <- struct{}{}
				select {
				case <-resume:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		return err
	}
	c := sandboxEtcd(t, intercept)
	root := "/node-interleave"
	s := &Store{client: c, root: root, sandbox: true}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, kind := range []string{"fence", "target", "state", "authorization"} {
		r := seedSandboxNode(t, c, root, kind)
		keys := nodeKeys(root, r)
		key := keys.fence
		switch kind {
		case "target":
			key = keys.target
		case "state":
			key = keys.state
		case "authorization":
			key = keysFor(root, controller.AtomicCommit{TenantID: r.Before.Identity.TenantID}, 0, "").fence
		}
		value, err := c.Get(ctx, key)
		if err != nil || len(value.Kvs) != 1 {
			t.Fatalf("missing %s record", kind)
		}
		done := make(chan error, 1)
		armed.Store(true)
		go func() { _, err := nodeApply(s, r); done <- err }()
		select {
		case <-seen:
		case <-ctx.Done():
			t.Fatal("snapshot interceptor timed out")
		}
		if _, err = c.Put(ctx, key, string(value.Kvs[0].Value)); err != nil {
			close(resume)
			t.Fatal(err)
		}
		resume <- struct{}{}
		if err := <-done; err == nil {
			t.Fatalf("%s rewrite accepted", kind)
		}
		event, err := c.Get(ctx, keys.event)
		if err != nil || len(event.Kvs) != 0 {
			t.Fatalf("%s rewrite wrote an event: %v", kind, err)
		}
	}
}
