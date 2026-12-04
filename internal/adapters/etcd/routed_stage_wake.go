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
	keys := []routeStageWakeKey{}
	if configured != nil && len(observations) != 0 {
		scope := keysFor(s.root, controller.AtomicCommit{TenantID: configured.TenantID, ResourceID: configured.ResourceID}, 0, "")
		keys = append(keys, routeStageWakeKey{key: scope.current, after: observations[0].StoreRevision})
	}
	for _, observation := range observations {
		for _, key := range observation.stageWakeKeys {
			keys = append(keys, routeStageWakeKey{key: key, after: observation.StoreRevision, putOnly: true})
		}
	}
	return s.waitRouteStageKeys(ctx, keys)
}

type routeStageWakeKey struct {
	key     string
	after   int64
	putOnly bool
}

func (s *Store) waitRouteStageKeys(ctx context.Context, keys []routeStageWakeKey) error {
	wait, cancel := context.WithCancel(clientv3.WithRequireLeader(ctx))
	defer cancel()
	cases := []reflect.SelectCase{{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(wait.Done())}}
	seen := make(map[string]bool)
	for _, watch := range keys {
		if len(seen) >= maxRouteStageWakeKeys {
			break
		}
		if seen[watch.key] || watch.after <= 0 || watch.after == math.MaxInt64 {
			continue
		}
		seen[watch.key] = true
		options := []clientv3.OpOption{clientv3.WithRev(watch.after + 1)}
		if watch.putOnly {
			options = append(options, clientv3.WithFilterDelete())
		}
		response := s.client.Watch(wait, watch.key, options...)
		cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(response)})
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
