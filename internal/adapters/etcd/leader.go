package etcd

import (
	"context"
	"errors"
	"fmt"
	"slices"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
)

// ClusterMaintenance is the subset of the etcd client used to inspect and
// transfer raft leadership. etcdCluster implements it with the configured mTLS
// client; tests supply a deterministic fake.
type ClusterMaintenance interface {
	Status(ctx context.Context, endpoint string) (*clientv3.StatusResponse, error)
	MemberList(ctx context.Context, opts ...clientv3.OpOption) (*clientv3.MemberListResponse, error)
	// MoveLeaderTo sends the transfer to the serving endpoint. etcd accepts a
	// leadership transfer only on the current leader, and the client picks
	// that member from an observed status rather than a load-balanced dial.
	MoveLeaderTo(ctx context.Context, endpoint string, transfereeID uint64) error
	Endpoints() []string
}

// etcdCluster wraps a server-specific client. Leadership transfers dial the
// observed leader directly so they cannot land on a follower.
type etcdCluster struct{ client *clientv3.Client }

func (c etcdCluster) Endpoints() []string { return c.client.Endpoints() }

func (c etcdCluster) Status(ctx context.Context, endpoint string) (*clientv3.StatusResponse, error) {
	return c.client.Status(ctx, endpoint)
}

func (c etcdCluster) MemberList(ctx context.Context, opts ...clientv3.OpOption) (*clientv3.MemberListResponse, error) {
	return c.client.MemberList(ctx, opts...)
}

func (c etcdCluster) MoveLeaderTo(ctx context.Context, endpoint string, transfereeID uint64) error {
	connection, err := c.client.Dial(endpoint)
	if err != nil {
		return err
	}
	defer connection.Close()
	_, err = pb.NewMaintenanceClient(connection).MoveLeader(ctx, &pb.MoveLeaderRequest{TargetID: transfereeID})
	return err
}

var (
	ErrLeaderUnknown      = errors.New("etcd cluster has no observable leader")
	ErrLeaderPreference   = errors.New("no preferred etcd member exists in the cluster")
	ErrLeaderMemberAbsent = errors.New("etcd leader is not present in the member list")
)

// LeaderPlacement records one reconciliation result. Moved is true only after
// the cluster acknowledged the leadership transfer.
type LeaderPlacement struct {
	LeaderID   uint64
	LeaderName string
	TargetID   uint64
	TargetName string
	Moved      bool
}

// ReconcileLeader moves raft leadership to the first preferred member when the
// current leader is outside the preferred set. An empty preference list
// disables the check. Member names come from the native etcd member name, so
// no site is inferred from addresses.
func ReconcileLeader(ctx context.Context, client ClusterMaintenance, preferred []string, timeouts Timeouts) (LeaderPlacement, error) {
	var placement LeaderPlacement
	if ctx == nil || client == nil || len(preferred) == 0 {
		return placement, nil
	}
	for _, name := range preferred {
		if name == "" {
			return placement, ErrLeaderPreference
		}
	}
	leaderID, leaderEndpoint, err := observedLeader(ctx, client, timeouts)
	if err != nil {
		return placement, err
	}
	placement.LeaderID = leaderID
	listCtx, cancel := context.WithTimeout(ctx, timeouts.write())
	defer cancel()
	members, err := client.MemberList(listCtx)
	if err != nil || members == nil || len(members.Members) == 0 {
		return placement, fmt.Errorf("etcd member list: %w", ErrLeaderUnknown)
	}
	byID := make(map[uint64]string, len(members.Members))
	for _, member := range members.Members {
		byID[member.ID] = member.Name
	}
	placement.LeaderName = byID[leaderID]
	if placement.LeaderName == "" {
		return placement, ErrLeaderMemberAbsent
	}
	if slices.Contains(preferred, placement.LeaderName) {
		return placement, nil
	}
	for _, name := range preferred {
		for id, memberName := range byID {
			if memberName != name || id == leaderID {
				continue
			}
			placement.TargetID, placement.TargetName = id, name
			moveCtx, cancel := context.WithTimeout(ctx, timeouts.write())
			err := client.MoveLeaderTo(moveCtx, leaderEndpoint, id)
			cancel()
			if err != nil {
				return placement, fmt.Errorf("move leader to %s: %w", name, err)
			}
			placement.Moved = true
			return placement, nil
		}
	}
	return placement, ErrLeaderPreference
}

// observedLeader asks members in order until one reports a leader. A stale or
// partitioned endpoint is skipped; a cluster without any leader is reported.
func observedLeader(ctx context.Context, client ClusterMaintenance, timeouts Timeouts) (uint64, string, error) {
	var lastErr error
	var reportedLeader uint64
	var reportedEndpoint string
	for _, endpoint := range client.Endpoints() {
		probe, cancel := context.WithTimeout(ctx, timeouts.write())
		status, err := client.Status(probe, endpoint)
		cancel()
		if err != nil || status == nil {
			if err != nil {
				lastErr = err
			}
			continue
		}
		if status.Leader == 0 {
			continue
		}
		// A leader accepts the transfer; a follower reports the leader's ID
		// but rejects the request. Prefer a member that is the leader itself.
		if status.Header == nil || status.Header.MemberId == status.Leader {
			return status.Leader, endpoint, nil
		}
		if reportedLeader == 0 {
			reportedLeader, reportedEndpoint = status.Leader, endpoint
		}
	}
	if reportedLeader != 0 {
		return reportedLeader, reportedEndpoint, nil
	}
	if lastErr != nil {
		return 0, "", fmt.Errorf("etcd leader status: %w", lastErr)
	}
	return 0, "", ErrLeaderUnknown
}
