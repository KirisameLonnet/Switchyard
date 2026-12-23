//go:build linux

package openwrt

import (
	"context"
	"reflect"

	"switchyard/internal/domain"
)

// nativeSnapshot holds native command replies for the duration of one runtime
// observation. It is used by a single goroutine and never outlives the call.
type nativeSnapshot struct {
	replies map[string][]byte
	frozen  bool
}

type nativeSnapshotKey struct{}

func withNativeSnapshot(ctx context.Context) (context.Context, *nativeSnapshot) {
	snapshot := &nativeSnapshot{replies: map[string][]byte{}}
	return context.WithValue(ctx, nativeSnapshotKey{}, snapshot), snapshot
}

type leaseSnapshot struct {
	forward    FW4ForwardObservation
	classifier fw4ClassifierObservation
}

// readLeaseSnapshot reads both leased hooks once. Every command whose reply the
// intermediate steps may reuse is consumed here, so it must stay reflected in
// the compared result.
func readLeaseSnapshot(ctx context.Context, lease domain.OpenWrtForwardLease) (leaseSnapshot, error) {
	var empty leaseSnapshot
	forward, err := readFW4ForwardLease(ctx, lease)
	if err != nil {
		return empty, err
	}
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != forward.Native.FW4GeneratedDigest {
		return empty, changedBetweenReads(err)
	}
	classifier, err := observeFW4Classifier(ctx, forward.Chain, lease.LeaseID, string(generated))
	if err != nil {
		return empty, err
	}
	return leaseSnapshot{forward, classifier}, nil
}

// observeBetweenSnapshots reads the leased native state, lets body reuse those
// replies, then reads it all again and requires the same result. Commands that
// the opening read did not issue are never reused.
func observeBetweenSnapshots(ctx context.Context, lease domain.OpenWrtForwardLease, body func(context.Context) error) error {
	shared, snapshot := withNativeSnapshot(ctx)
	before, err := readLeaseSnapshot(shared, lease)
	if err != nil {
		return err
	}
	snapshot.frozen = true
	if err := body(shared); err != nil {
		return err
	}
	closing, _ := withNativeSnapshot(ctx)
	after, err := readLeaseSnapshot(closing, lease)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(before, after) {
		return ErrObservationRace
	}
	return nil
}
