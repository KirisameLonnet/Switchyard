package etcd

import (
	"context"
	"errors"
	"testing"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
)

type fakeMaintenance struct {
	endpoints      []string
	leader         uint64
	members        []*pb.Member
	moved          []uint64
	moveErr        error
	leaderEndpoint string
	wrongEndpoint  bool
	statusErr      map[string]error
	statuses       map[string]uint64
}

func (f *fakeMaintenance) Endpoints() []string { return f.endpoints }

func (f *fakeMaintenance) Status(_ context.Context, endpoint string) (*clientv3.StatusResponse, error) {
	if err := f.statusErr[endpoint]; err != nil {
		return nil, err
	}
	leader := f.leader
	if observed, ok := f.statuses[endpoint]; ok {
		leader = observed
	}
	return &clientv3.StatusResponse{Leader: leader}, nil
}

func (f *fakeMaintenance) MemberList(context.Context, ...clientv3.OpOption) (*clientv3.MemberListResponse, error) {
	return &clientv3.MemberListResponse{Members: f.members}, nil
}

func (f *fakeMaintenance) MoveLeaderTo(_ context.Context, endpoint string, id uint64) error {
	if f.moveErr != nil {
		return f.moveErr
	}
	if endpoint != f.leaderEndpoint {
		f.wrongEndpoint = true
	}
	f.moved = append(f.moved, id)
	return nil
}

func leaderFixture(endpoints []string, leader uint64, members ...*pb.Member) *fakeMaintenance {
	return &fakeMaintenance{endpoints: endpoints, leader: leader, members: members,
		leaderEndpoint: endpoints[0], statusErr: map[string]error{}, statuses: map[string]uint64{}}
}

func member(id uint64, name string) *pb.Member { return &pb.Member{ID: id, Name: name} }

func TestReconcileLeaderMovesArbiterLeaderHome(t *testing.T) {
	client := leaderFixture([]string{"a", "b", "c"}, 3, member(1, "company"), member(2, "dorm"), member(3, "arbiter"))
	placement, err := ReconcileLeader(t.Context(), client, []string{"company", "dorm"}, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	if !placement.Moved || placement.LeaderName != "arbiter" || placement.TargetName != "company" ||
		placement.TargetID != 1 || len(client.moved) != 1 || client.moved[0] != 1 || client.wrongEndpoint {
		t.Fatalf("unexpected placement: %+v moved=%v", placement, client.moved)
	}
}

func TestReconcileLeaderKeepsPreferredLeader(t *testing.T) {
	client := leaderFixture([]string{"a"}, 2, member(1, "company"), member(2, "dorm"), member(3, "arbiter"))
	placement, err := ReconcileLeader(t.Context(), client, []string{"company", "dorm"}, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	if placement.Moved || placement.LeaderName != "dorm" || len(client.moved) != 0 {
		t.Fatalf("preferred leader was moved: %+v %v", placement, client.moved)
	}
}

func TestReconcileLeaderRequiresPreferredMember(t *testing.T) {
	client := leaderFixture([]string{"a"}, 3, member(1, "other"), member(3, "arbiter"))
	placement, err := ReconcileLeader(t.Context(), client, []string{"company"}, Timeouts{})
	if !errors.Is(err, ErrLeaderPreference) || placement.Moved || len(client.moved) != 0 {
		t.Fatalf("absent preferred member moved leadership: %v %+v %v", err, placement, client.moved)
	}
}

func TestReconcileLeaderSkipsUnreachableEndpoint(t *testing.T) {
	client := leaderFixture([]string{"dead", "live"}, 2, member(1, "company"), member(2, "dorm"), member(3, "arbiter"))
	client.statusErr["dead"] = errors.New("connection refused")
	placement, err := ReconcileLeader(t.Context(), client, []string{"dorm"}, Timeouts{})
	if err != nil || placement.Moved || placement.LeaderName != "dorm" || client.moved != nil {
		t.Fatalf("reachable member was not used: %v %+v %v", err, placement, client.moved)
	}
}

func TestReconcileLeaderReportsUnobservableLeader(t *testing.T) {
	client := leaderFixture([]string{"a"}, 0, member(1, "company"))
	if _, err := ReconcileLeader(t.Context(), client, []string{"company"}, Timeouts{}); !errors.Is(err, ErrLeaderUnknown) {
		t.Fatalf("missing leader was accepted: %v", err)
	}
	if len(client.moved) != 0 {
		t.Fatal("leadership moved without an observed leader")
	}
}

func TestReconcileLeaderKeepsClusterOnFailedMove(t *testing.T) {
	client := leaderFixture([]string{"a"}, 3, member(1, "company"), member(3, "arbiter"))
	client.moveErr = errors.New("raft transfer refused")
	placement, err := ReconcileLeader(t.Context(), client, []string{"company"}, Timeouts{})
	if err == nil || placement.Moved || placement.TargetName != "company" {
		t.Fatalf("failed transfer was treated as done: %v %+v", err, placement)
	}
}

func TestReconcileLeaderDisabledWithoutPreference(t *testing.T) {
	client := leaderFixture([]string{"a"}, 3, member(3, "arbiter"))
	placement, err := ReconcileLeader(t.Context(), client, nil, Timeouts{})
	if err != nil || placement.Moved || len(client.moved) != 0 {
		t.Fatalf("empty preference changed the cluster: %v %+v", err, placement)
	}
}
