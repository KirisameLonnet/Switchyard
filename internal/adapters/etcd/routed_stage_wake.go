package etcd

import (
	"context"
	"errors"
	"math"
	"reflect"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
)

// All watches belong to one wait between reconciliation passes. The deadline
// bounds their lifetime even when every node is silent.
const maxRouteStageWakeKeys = 128

// WaitRoutedStageProgress wakes once for a batch of exact keys from verified
// staged assignments. The next reconciliation handles all observations.
func (s *Store) WaitRoutedStageProgress(ctx context.Context, configured *RoutedResourceScope,
	observations ...RoutedScheduleObservation,
) error {
	wait, cancel := context.WithCancel(clientv3.WithRequireLeader(ctx))
	defer cancel()
	cases := []reflect.SelectCase{{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(wait.Done())}}
	seen := make(map[string]bool)
	watch := func(key string, after int64, opts ...clientv3.OpOption) {
		if len(seen) >= maxRouteStageWakeKeys || seen[key] || after <= 0 || after == math.MaxInt64 {
			return
		}
		seen[key] = true
		response := s.client.Watch(wait, key, append(opts, clientv3.WithRev(after+1))...)
		cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(response)})
	}
	if configured != nil && len(observations) != 0 {
		keys := keysFor(s.root, controller.AtomicCommit{TenantID: configured.TenantID, ResourceID: configured.ResourceID}, 0, "")
		watch(keys.current, observations[0].StoreRevision)
	}
	for _, observation := range observations {
		for _, key := range observation.stageWakeKeys {
			watch(key, observation.StoreRevision, clientv3.WithFilterDelete())
		}
	}
	for {
		index, value, open := reflect.Select(cases)
		if index == 0 {
			return ctx.Err()
		}
		if !open {
			return ErrRoutedWatchClosed
		}
		response := value.Interface().(clientv3.WatchResponse)
		if response.Canceled || response.Err() != nil {
			return errors.Join(ErrRoutedWatchClosed, response.Err())
		}
		if len(response.Events) != 0 {
			return nil
		}
	}
}
