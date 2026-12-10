package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
)

func TestEtcdTimeoutSettingsDefaultsAndBounds(t *testing.T) {
	resolved, err := (*etcdTimeoutSettings)(nil).resolve()
	if err != nil || resolved != defaultETCDTimeouts {
		t.Fatalf("missing settings changed defaults: %+v %v", resolved, err)
	}
	if resolved.Write != 2*time.Second || resolved.Dial != 3*time.Second ||
		resolved.KeepAliveTime != 6*time.Second || resolved.KeepAliveTimeout != time.Second {
		t.Fatalf("defaults drifted from the previously hardcoded values: %+v", resolved)
	}
	override, err := (&etcdTimeoutSettings{WriteMilliseconds: 5000, DialMilliseconds: 4000,
		KeepAliveTimeMilliseconds: 9000, KeepAliveTimeoutMilliseconds: 2500}).resolve()
	if err != nil || override.Write != 5*time.Second || override.Dial != 4*time.Second ||
		override.KeepAliveTime != 9*time.Second || override.KeepAliveTimeout != 2500*time.Millisecond {
		t.Fatalf("valid overrides ignored: %+v %v", override, err)
	}
	for name, settings := range map[string]etcdTimeoutSettings{
		"write too small":       {WriteMilliseconds: 50},
		"write too large":       {WriteMilliseconds: maxEtcdWriteMilliseconds + 1},
		"dial too small":        {DialMilliseconds: 10},
		"dial too large":        {DialMilliseconds: maxEtcdDialMilliseconds + 1},
		"keepalive negative":    {KeepAliveTimeMilliseconds: -1},
		"keepalive too large":   {KeepAliveTimeMilliseconds: maxEtcdKeepAliveMsBound + 1},
		"keepalive timeout low": {KeepAliveTimeoutMilliseconds: 1},
		"keepalive timeout max": {KeepAliveTimeoutMilliseconds: maxEtcdKeepAliveTimeoutMS + 1},
	} {
		if _, err := settings.resolve(); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestValidateLeaderPreference(t *testing.T) {
	if err := validateLeaderPreference(nil); err != nil {
		t.Fatal(err)
	}
	if err := validateLeaderPreference([]string{"company", "dorm"}); err != nil {
		t.Fatal(err)
	}
	if err := validateLeaderPreference([]string{"company", "company"}); err == nil {
		t.Fatal("duplicate preference accepted")
	}
	if err := validateLeaderPreference([]string{""}); err == nil {
		t.Fatal("empty preference accepted")
	}
	tooMany := make([]string, 17)
	for i := range tooMany {
		tooMany[i] = string(rune('a' + i))
	}
	if err := validateLeaderPreference(tooMany); err == nil {
		t.Fatal("oversized preference accepted")
	}
}

func validServeConfig() serveConfig {
	return serveConfig{
		HTTPListen: "127.0.0.1:8443", BrowserOrigin: "https://127.0.0.1:8443",
		GRPC: serveGRPC{CurrentIntent: "127.0.0.1:8444", Release: "127.0.0.1:8445", Work: "127.0.0.1:8446",
			Preview: "127.0.0.1:8447", ClientCAPEM: "pem"},
		TLSCertFile: "/tmp/cert.pem", TLSKeyFile: "/tmp/key.pem", BootstrapSocket: "/tmp/admin.sock",
		ETCD:     serveETCD{Endpoints: []string{"https://127.0.0.1:2379"}, Root: "/switchyard", CAPEM: "pem"},
		Recovery: serveRecovery{HeadKey: "/recovery/head", ClusterID: 7, AuthorityID: "authority", Epoch: "epoch"},
		Ory:      serveOry{Whoami: "https://127.0.0.1:4433", CookieName: "session", PrincipalBinding: "switchyard", CAPEM: "pem"},
		Postgres: servePG{DSN: "postgres://localhost/switchyard", Key: "key"},
	}
}

func writeServeConfig(t *testing.T, config serveConfig) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "serve.json")
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestServeConfigEtcdTimeoutsAndLeaderPreference(t *testing.T) {
	config := validServeConfig()
	config.LeaderPreference = []string{"company", "dorm"}
	config.ETCDTimeouts = &etcdTimeoutSettings{WriteMilliseconds: 4500, DialMilliseconds: 3500,
		KeepAliveTimeMilliseconds: 8000, KeepAliveTimeoutMilliseconds: 2000}
	parsed, err := readServeComponentConfig(writeServeConfig(t, config), componentAll)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := parsed.etcdTimeouts()
	if err != nil || resolved.Write != 4500*time.Millisecond || resolved.Dial != 3500*time.Millisecond ||
		resolved.KeepAliveTime != 8*time.Second || resolved.KeepAliveTimeout != 2*time.Second {
		t.Fatalf("configured etcd timeouts lost: %+v %v", resolved, err)
	}
	if len(parsed.LeaderPreference) != 2 || parsed.LeaderPreference[0] != "company" {
		t.Fatalf("leader preference lost: %+v", parsed.LeaderPreference)
	}
	omitted := validServeConfig()
	parsed, err = readServeComponentConfig(writeServeConfig(t, omitted), componentAll)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err = parsed.etcdTimeouts()
	if err != nil || resolved != defaultETCDTimeouts {
		t.Fatalf("omitted timeouts did not fall back to defaults: %+v %v", resolved, err)
	}
}

func TestServeConfigRejectsInvalidEtcdTimeoutsAndPreference(t *testing.T) {
	invalidTimeout := validServeConfig()
	invalidTimeout.ETCDTimeouts = &etcdTimeoutSettings{DialMilliseconds: 1}
	if _, err := readServeComponentConfig(writeServeConfig(t, invalidTimeout), componentAll); err == nil {
		t.Fatal("invalid dial timeout accepted")
	}
	duplicate := validServeConfig()
	duplicate.LeaderPreference = []string{"company", "company"}
	if _, err := readServeComponentConfig(writeServeConfig(t, duplicate), componentAll); err == nil {
		t.Fatal("duplicate leader preference accepted")
	}
}

type fakeCluster struct {
	endpoints []string
	leader    uint64
	members   []*pb.Member
	moves     []string
	moveErr   error
}

func (f *fakeCluster) Endpoints() []string { return f.endpoints }

func (f *fakeCluster) Status(context.Context, string) (*clientv3.StatusResponse, error) {
	return &clientv3.StatusResponse{Leader: f.leader, Header: &pb.ResponseHeader{MemberId: f.leader}}, nil
}

func (f *fakeCluster) MemberList(context.Context, ...clientv3.OpOption) (*clientv3.MemberListResponse, error) {
	return &clientv3.MemberListResponse{Members: f.members}, nil
}

func (f *fakeCluster) MoveLeaderTo(_ context.Context, _ string, id uint64) error {
	if f.moveErr != nil {
		return f.moveErr
	}
	f.moves = append(f.moves, "moved")
	return nil
}

func TestReconcileLeaderClustersRequiresLeaseAndKeepsServingOnFailure(t *testing.T) {
	intent := &fakeCluster{endpoints: []string{"a"}, leader: 3, members: []*pb.Member{
		{ID: 1, Name: "company"}, {ID: 2, Name: "dorm"}, {ID: 3, Name: "arbiter"}}}
	recovery := &fakeCluster{endpoints: []string{"b"}, leader: 3, members: []*pb.Member{
		{ID: 1, Name: "company"}, {ID: 2, Name: "dorm"}, {ID: 3, Name: "arbiter"}}}
	recovery.moveErr = errTestTransfer
	held := false
	acquire := func(context.Context) (func(), bool, error) { return func() {}, held, nil }
	if len(intent.moves)+len(recovery.moves) != 0 {
		t.Fatal("fixture starts dirty")
	}
	reconcileLeaderClusters(t.Context(), etcd.Timeouts{Write: time.Second}, intent, recovery, []string{"company"}, acquire)
	if len(intent.moves) != 0 {
		t.Fatal("leadership moved without the shared lease")
	}
	held = true
	reconcileLeaderClusters(t.Context(), etcd.Timeouts{Write: time.Second}, intent, recovery, []string{"company"}, acquire)
	if len(intent.moves) != 1 {
		t.Fatalf("intent leadership not reconciled: %v", intent.moves)
	}
	if len(recovery.moves) != 0 {
		t.Fatal("failed transfer recorded a move")
	}
}

var errTestTransfer = &transferError{}

type transferError struct{}

func (*transferError) Error() string { return "transfer refused" }
