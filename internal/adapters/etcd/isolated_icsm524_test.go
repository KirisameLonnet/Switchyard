//go:build switchyard_isolated_test

package etcd

import (
	"context"
	"errors"
	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"google.golang.org/grpc"
	"switchyard/internal/domain"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsolated524RejectsUnmarkedEnvironment(t *testing.T) {
	t.Setenv("SWITCHYARD_ORY_ISOLATED", "")
	if fixture, err := NewIsolated524(domain.AuthSnapshot{}); err == nil || fixture != nil {
		if fixture != nil {
			fixture.Close()
		}
		t.Fatal("fixture accepted without isolated container marker")
	}
	if store, err := NewCommitStore(nil, ""); err != ErrIndependentEpochRequired || store != nil {
		t.Fatal("opt-in fixture changed production constructor")
	}
}

func TestIsolated524BarrierWaitsForBothAndHonorsCancellation(t *testing.T) {
	root := "/icsm-524-fresh/tenants/" + component("tenant-a")
	resource := root + "/resources/" + component("resource-a")
	makeTxn := func(key string) *etcdserverpb.TxnRequest {
		put := func(key string) *etcdserverpb.RequestOp {
			return &etcdserverpb.RequestOp{Request: &etcdserverpb.RequestOp_RequestPut{RequestPut: &etcdserverpb.PutRequest{Key: []byte(key)}}}
		}
		return &etcdserverpb.TxnRequest{Compare: []*etcdserverpb.Compare{{Key: []byte(resource + "/current"), Target: etcdserverpb.Compare_MOD, Result: etcdserverpb.Compare_EQUAL, TargetUnion: &etcdserverpb.Compare_ModRevision{ModRevision: 9}}}, Success: []*etcdserverpb.RequestOp{put(resource + "/versions/00000000000000000002"), put(root + "/idempotency/" + component(key))}}
	}
	makeFixture := func() *Isolated524 {
		f := &Isolated524{}
		before := &Isolated524State{values: map[string]isolated524Value{resource + "/current": {revision: 9}}}
		if err := f.ArmConcurrent(before); err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := makeFixture()
	reached := make(chan struct{}, 2)
	var invoked atomic.Int32
	invoker := func(context.Context, string, any, any, *grpc.ClientConn, ...grpc.CallOption) error {
		invoked.Add(1)
		return nil
	}
	invoke := func(key string) {
		reached <- struct{}{}
		if err := f.interceptConcurrent(context.Background(), "/etcdserverpb.KV/Txn", makeTxn(key), nil, nil, invoker); err != nil {
			t.Error(err)
		}
	}
	done := make(chan struct{}, 2)
	go func() { defer func() { done <- struct{}{} }(); invoke("concurrent-a") }()
	<-reached
	select {
	case <-done:
		t.Fatal("first write escaped barrier")
	case <-time.After(30 * time.Millisecond):
	}
	go func() { defer func() { done <- struct{}{} }(); invoke("concurrent-b") }()
	<-done
	<-done
	if invoked.Load() != 2 {
		t.Fatal("barrier did not release both writes")
	}
	f = makeFixture()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := f.interceptConcurrent(ctx, "/etcdserverpb.KV/Txn", makeTxn("concurrent-a"), nil, nil, invoker); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("barrier cancellation: %v", err)
	}
	if invoked.Load() != 2 {
		t.Fatal("cancelled write escaped barrier")
	}
}
