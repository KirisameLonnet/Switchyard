package etcd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

type threeSiteMember struct {
	name, client, peer string
	port               int
	process            *os.Process
}

// TestLeaderThreeSitesWithNetem exercises the three-site layout with real etcd
// members on one host: two low-latency members and one arbitrated member with
// an injected 160 ms round trip. It requires the verified etcd binary and
// CAP_NET_ADMIN on the loopback interface (an unprivileged user network
// namespace is enough). Without that privilege it skips with the tc reason.
func TestLeaderThreeSitesWithNetem(t *testing.T) {
	binary := os.Getenv("SWITCHYARD_ETCD_TEST_BINARY")
	if binary == "" {
		t.Skip("set SWITCHYARD_ETCD_TEST_BINARY to the verified etcd v3.6.17 linux/amd64 binary")
	}
	dir, err := os.MkdirTemp("", "swl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	etcdBinary, err := copyVerifiedEtcd(binary, dir)
	if err != nil {
		t.Fatal(err)
	}
	members := make([]threeSiteMember, 3)
	initial := make([]string, len(members))
	for i := range members {
		clientPort, peerPort := freeLoopbackPort(t), freeLoopbackPort(t)
		members[i] = threeSiteMember{
			name:   fmt.Sprintf("site-%d", i+1),
			client: "http://127.0.0.1:" + strconv.Itoa(clientPort),
			peer:   "http://127.0.0.1:" + strconv.Itoa(peerPort),
			port:   clientPort,
		}
		initial[i] = members[i].name + "=" + members[i].peer
	}
	cluster := strings.Join(initial, ",")
	token := filepath.Base(dir) + "-three-sites"
	processes := make([]*exec.Cmd, 0, len(members))
	start := func(index int) {
		t.Helper()
		m := members[index]
		cmd := exec.CommandContext(t.Context(), etcdBinary,
			"--name="+m.name, "--data-dir="+filepath.Join(dir, m.name),
			"--listen-client-urls="+m.client, "--advertise-client-urls="+m.client,
			"--listen-peer-urls="+m.peer, "--initial-advertise-peer-urls="+m.peer,
			"--initial-cluster="+cluster, "--initial-cluster-token="+token,
			"--heartbeat-interval=250", "--election-timeout=3000", "--log-level=error")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start member %s: %v", m.name, err)
		}
		members[index].process = cmd.Process
		processes = append(processes, cmd)
	}
	for index := range members {
		start(index)
	}
	t.Cleanup(func() {
		for _, cmd := range processes {
			if cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		}
	})
	applyArbiterDelay(t, members[2].port, peerPortOf(t, members[2].peer))
	client, err := clientv3.New(clientv3.Config{
		Endpoints:   []string{members[0].client, members[1].client, members[2].client},
		DialTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	timeouts := Timeouts{Write: 8 * time.Second}
	waitThreeSitesReady(t, ctx, client, members)
	// Place leadership on the arbitrated member, then let the reconciler move
	// it home. The transfer is sent to the current leader directly.
	leaderID, leaderEndpoint := observeLeader(t, ctx, client, members)
	arbiterID := memberID(t, ctx, client, members[2].name)
	if err := (etcdCluster{client}).MoveLeaderTo(ctx, leaderEndpoint, arbiterID); err != nil {
		t.Fatalf("place leader on the arbitrated member: %v", err)
	}
	waitLeaderAt(t, ctx, client, members, arbiterID)
	placement, err := ReconcileLeader(ctx, etcdCluster{client}, []string{members[0].name, members[1].name}, timeouts)
	if err != nil {
		t.Fatalf("reconcile leader: %v", err)
	}
	if !placement.Moved || placement.TargetName == members[2].name || placement.TargetName == "" {
		t.Fatalf("leader did not move home: %+v", placement)
	}
	id, _ := observeLeader(t, ctx, client, members)
	if id == arbiterID || id == leaderID && placement.LeaderName != members[2].name {
		t.Fatalf("arbitrated member kept leadership: %+v", placement)
	}
	putCtx, cancelPut := context.WithTimeout(ctx, timeouts.write())
	_, err = client.Put(putCtx, "/three-sites/after-move", "written")
	cancelPut()
	if err != nil {
		t.Fatalf("write after the leader moved home: %v", err)
	}
	_ = members[2].process.Kill()
	_ = processes[2].Wait()
	killCtx, cancelKill := context.WithTimeout(ctx, 45*time.Second)
	defer cancelKill()
	waitWrite(t, killCtx, client, "/three-sites/after-failure", "quorum", timeouts)
	t.Log("160 ms arbitrated member, leadership moved home, one member killed, quorum writes retained")
}

func peerPortOf(t *testing.T, peer string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(peer, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// applyArbiterDelay adds an 80 ms one-way netem delay in both directions for
// the arbitrated member's client and peer ports, giving a 160 ms round trip.
// Filters match only those ports, so the two domestic members stay local.
func applyArbiterDelay(t *testing.T, clientPort, peerPort int) {
	t.Helper()
	run := func(args ...string) error {
		out, err := exec.Command("tc", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("tc %s: %v %s", strings.Join(args, " "), err, out)
		}
		return nil
	}
	// Only replace the default loopback qdisc. An existing custom qdisc
	// belongs to the host or a prior tool and must not be overwritten.
	if current, err := exec.Command("tc", "qdisc", "show", "dev", "lo").CombinedOutput(); err != nil ||
		!strings.Contains(string(current), "noqueue") {
		t.Skipf("loopback must use the default noqueue qdisc for netem injection: %v %s", err, current)
	}
	if err := run("qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3"); err != nil {
		t.Skipf("netem needs CAP_NET_ADMIN on loopback: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run()
	})
	if err := run("qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem", "delay", "80ms"); err != nil {
		t.Fatalf("netem on the arbitrated member: %v", err)
	}
	for _, port := range []int{clientPort, peerPort} {
		for _, direction := range []string{"dport", "sport"} {
			if err := run("filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1",
				"u32", "match", "ip", direction, strconv.Itoa(port), "0xffff", "flowid", "1:3"); err != nil {
				t.Fatalf("netem filter for %s %d: %v", direction, port, err)
			}
		}
	}
}

func waitThreeSitesReady(t *testing.T, ctx context.Context, client *clientv3.Client, members []threeSiteMember) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		roster, err := client.MemberList(probe)
		_, readErr := client.Get(probe, "/three-sites/health")
		var leader uint64
		for _, member := range members {
			if status, statusErr := client.Status(probe, member.client); statusErr == nil && status != nil && status.Leader != 0 {
				leader = status.Leader
				break
			}
		}
		cancel()
		if err == nil && readErr == nil && leader != 0 && len(roster.Members) == len(members) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("three-member cluster did not form: %v", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("three-member cluster did not form")
}

// observeLeader returns the current leader ID and the endpoint that reported
// it, so a transfer can be sent to the leader itself.
func observeLeader(t *testing.T, ctx context.Context, client *clientv3.Client, members []threeSiteMember) (uint64, string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		for _, member := range members {
			probe, cancel := context.WithTimeout(ctx, 3*time.Second)
			status, err := client.Status(probe, member.client)
			cancel()
			if err != nil || status == nil {
				continue
			}
			if status.Leader != 0 && status.Header != nil && status.Header.MemberId == status.Leader {
				return status.Leader, member.client
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("no member reported itself as leader")
	return 0, ""
}

// waitLeaderAt waits until the arbitrated member reports itself as leader, so
// the reconciler observes the intended starting placement.
func waitLeaderAt(t *testing.T, ctx context.Context, client *clientv3.Client, members []threeSiteMember, id uint64) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		for _, member := range members {
			probe, cancel := context.WithTimeout(ctx, 3*time.Second)
			status, err := client.Status(probe, member.client)
			cancel()
			if err == nil && status != nil && status.Leader == id && status.Header != nil && status.Header.MemberId == id {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("arbitrated member did not take leadership: %v", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("arbitrated member did not take leadership")
}

func memberID(t *testing.T, ctx context.Context, client *clientv3.Client, name string) uint64 {
	t.Helper()
	roster, err := client.MemberList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range roster.Members {
		if member.Name == name {
			return member.ID
		}
	}
	t.Fatalf("member %q missing", name)
	return 0
}

func waitWrite(t *testing.T, ctx context.Context, client *clientv3.Client, key, value string, timeouts Timeouts) {
	t.Helper()
	var lastErr error
	for ctx.Err() == nil {
		putCtx, cancel := context.WithTimeout(ctx, timeouts.write())
		_, lastErr = client.Put(putCtx, key, value)
		cancel()
		if lastErr == nil {
			readCtx, cancelRead := context.WithTimeout(ctx, timeouts.write())
			result, err := client.Get(readCtx, key)
			cancelRead()
			if err == nil && len(result.Kvs) == 1 && string(result.Kvs[0].Value) == value {
				return
			}
			lastErr = errors.New("written value not observed")
		}
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatalf("quorum write failed: %v", lastErr)
}
