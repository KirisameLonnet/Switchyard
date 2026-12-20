package etcd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/egressswitch"
)

func quorumHexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func startSingleAuthorityEtcd(t *testing.T, etcdBinary, dir string) (string, *clientv3.Client) {
	t.Helper()
	clientPort, peerPort := freeLoopbackPort(t), freeLoopbackPort(t)
	clientURL := "http://127.0.0.1:" + strconv.Itoa(clientPort)
	peerURL := "http://127.0.0.1:" + strconv.Itoa(peerPort)
	cmd := exec.CommandContext(t.Context(), etcdBinary,
		"--name=authority", "--data-dir="+filepath.Join(dir, "authority"),
		"--listen-client-urls="+clientURL, "--advertise-client-urls="+clientURL,
		"--listen-peer-urls="+peerURL, "--initial-advertise-peer-urls="+peerURL,
		"--initial-cluster=authority="+peerURL, "--initial-cluster-token="+filepath.Base(dir)+"-authority",
		"--heartbeat-interval=100", "--election-timeout=1000", "--log-level=error")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start authority etcd: %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	client, err := clientv3.New(clientv3.Config{
		Endpoints:   []string{clientURL},
		DialTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		probe, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		_, err := client.Get(probe, "/health")
		cancel()
		if err == nil {
			return clientURL, client
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("authority etcd did not become ready")
	return "", nil
}

// TestQuorumLossKeepsConfirmedForwardingAndRejectsStaleInstalls exercises icsm-85
// against a real three-member local etcd cluster plus a separate authority etcd:
//  1. Confirm initial intent (rev 1), node operation fence, and approved local
//     egress program (primary at 0, backup at 1).
//  2. Disconnect two of three intent etcd members with SIGSTOP (losing quorum):
//     global mutations (CommitIntent, RecordEgressSwitchObservation, directive
//     Issue, node CAS apply) and linearizable reads fail on the surviving member,
//     while the local node keeps confirmed forwarding on primary, ignores suspect
//     jitter, switches only to the approved backup when primary is down, refuses
//     unapproved candidates/pins, and blocks instead of defaulting when all
//     approved candidates are down.
//  3. Resume the two members with SIGCONT (regaining quorum): pre-outage state is
//     intact, none of the rejected outage writes landed, a new advancing intent
//     (rev 2) commits, the approved outage switch observation persists, and
//     stale installs (old ExpectedRevision, old node CAS revisions, older switch
//     observation sequence, unapproved candidate, and stale directive version)
//     are rejected without overwriting or replaying stale state.
func TestQuorumLossKeepsConfirmedForwardingAndRejectsStaleInstalls(t *testing.T) {
	binary := os.Getenv("SWITCHYARD_ETCD_TEST_BINARY")
	if binary == "" {
		t.Skip("set SWITCHYARD_ETCD_TEST_BINARY to the verified etcd v3.6.17 linux/amd64 binary")
	}
	dir, err := os.MkdirTemp("", "swq-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	etcdBinary, err := copyVerifiedEtcd(binary, dir)
	if err != nil {
		t.Fatal(err)
	}

	_, authority := startSingleAuthorityEtcd(t, etcdBinary, dir)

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
	token := filepath.Base(dir) + "-quorum-loss"
	processes := make([]*exec.Cmd, 0, len(members))
	for i := range members {
		m := members[i]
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
		members[i].process = cmd.Process
		processes = append(processes, cmd)
	}
	t.Cleanup(func() {
		// Always SIGCONT before Kill so no stopped etcd member is left behind.
		for _, cmd := range processes {
			if cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
				_ = cmd.Process.Signal(syscall.SIGCONT)
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		}
	})

	clusterClient, err := clientv3.New(clientv3.Config{
		Endpoints:   []string{members[0].client, members[1].client, members[2].client},
		DialTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clusterClient.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	waitThreeSitesReady(t, ctx, clusterClient, members)

	clusterID := func(client *clientv3.Client) uint64 {
		t.Helper()
		res, err := client.Get(ctx, "/cluster-id")
		if err != nil || res.Header.ClusterId == 0 {
			t.Fatalf("get cluster ID: %v", err)
		}
		return res.Header.ClusterId
	}

	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, directivePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	const (
		root     = "/switchyard-quorum"
		headKey  = "/recovery/head"
		tenant   = "tenant"
		nodeID   = "node-1"
		nsID     = "root"
		groupID  = "0123456789abcdef"
		planHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	scope := domain.NodeRecoveryScope{TenantID: tenant, NodeID: nodeID, NamespaceID: nsID}
	program := domain.LinuxRoutedProgram{
		NodeID: nodeID, NamespaceID: nsID, NFTVersion: "1.1.7",
		Prerouting: domain.LinuxRouteChain{Table: "swy", Chain: "classify", LeaseID: "classified"},
		Selectors: []domain.LinuxSelectorGroup{{
			ID: groupID, Family: domain.PathIPv4, Initial: 0,
			Candidates: []domain.LinuxSelectorCandidate{
				{Position: 0, EgressID: "primary", LeaseID: "primary", Interface: "eth0", Gateway: netip.MustParseAddr("198.51.100.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
				{Position: 1, EgressID: "backup", LeaseID: "backup", Interface: "eth1", Gateway: netip.MustParseAddr("198.51.100.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
			},
		}},
	}
	attachPlan := func(s *Store) {
		s.egressPlan = func(context.Context, domain.NodeRecoveryScope) (string, domain.LinuxRoutedProgram, error) {
			return planHash, program, nil
		}
	}

	writerCert := tls.Certificate{Certificate: [][]byte{[]byte("fixture quorum controller certificate")}}
	head := WriterHead{
		AuthorityID: "authority", Epoch: "epoch-1", Generation: 1, State: "active",
		IntentClusterID:    clusterID(clusterClient),
		IntentRoot:         root,
		IntentServerKeys:   []string{strings.Repeat("a", 64)},
		WriterCertificates: []string{quorumHexSHA256(writerCert.Certificate[0])},
		RoutedSigners: []domain.NodeRecoverySigner{{
			Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(nodePub),
		}},
	}
	authorityID := clusterID(authority)
	if err := BootstrapWriterHead(ctx, authority, clusterClient, headKey, root, authorityID, head); err != nil {
		t.Fatal(err)
	}
	fence, err := NewWriterFence(ctx, authority, headKey, authorityID, head.AuthorityID, head.Epoch, writerCert, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFencedCommitStore(ctx, clusterClient, root, fence, Timeouts{Write: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	attachPlan(store)

	issuer, err := NewEgressSwitchDirectiveIssuer(store, directivePriv)
	if err != nil {
		t.Fatal(err)
	}
	issuer.WithAuthorization(func(context.Context, string, string) error { return nil })

	// Phase 1: Quorum healthy — commit intent revision 1 and seed node op.
	grant := seedGrant(t, clusterClient, root, tenant)
	rev1Req := atomicRequest(commitRequest(tenant, "forwarding-policy", "key-rev-1", "egress-primary-v1"), grant)
	rev1, err := store.CommitIntent(ctx, rev1Req)
	if err != nil || rev1.Revision != 1 {
		t.Fatalf("commit rev 1 with quorum healthy: %+v, %v", rev1, err)
	}
	nodeReq := seedSandboxNode(t, clusterClient, root, "node-tenant")
	rev1Keys := keysFor(root, rev1Req, 1, makeWorkID(tenant, rev1Req.IdempotencyKey))

	// Dedicated client/store targeting only site-1, created before quorum loss
	// so outage checks test an already-open controller hitting the surviving
	// minority member directly.
	survivorClient, err := clientv3.New(clientv3.Config{
		Endpoints:   []string{members[0].client},
		DialTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer survivorClient.Close()
	survivorStore, err := NewFencedCommitStore(ctx, survivorClient, root, fence, Timeouts{Write: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	attachPlan(survivorStore)
	survivorIssuer, err := NewEgressSwitchDirectiveIssuer(survivorStore, directivePriv)
	if err != nil {
		t.Fatal(err)
	}
	survivorIssuer.WithAuthorization(func(context.Context, string, string) error { return nil })

	// Phase 2: Disconnect 2 of 3 members (site-2, site-3) with SIGSTOP.
	// Only site-1 remains running; quorum is lost (1/3).
	for _, idx := range []int{1, 2} {
		if err := members[idx].process.Signal(syscall.SIGSTOP); err != nil {
			t.Fatalf("SIGSTOP %s: %v", members[idx].name, err)
		}
	}
	resumed := false
	defer func() {
		if !resumed {
			for _, idx := range []int{1, 2} {
				_ = members[idx].process.Signal(syscall.SIGCONT)
			}
		}
	}()

	outageTimeout := 2500 * time.Millisecond

	// 2a-pre. Opening a new fenced store on the surviving minority member fails without quorum.
	outageOpenCtx, cancelOpen := context.WithTimeout(ctx, outageTimeout)
	if _, err := NewFencedCommitStore(outageOpenCtx, survivorClient, root, fence, Timeouts{Write: 2 * time.Second}); err == nil {
		cancelOpen()
		t.Fatal("NewFencedCommitStore succeeded on surviving minority member without quorum")
	}
	cancelOpen()

	// 2a. Direct linearizable read on surviving member fails without quorum.
	outageReadCtx, cancelRead := context.WithTimeout(ctx, outageTimeout)
	_, readErr := survivorClient.Get(outageReadCtx, rev1Keys.current)
	cancelRead()
	if readErr == nil {
		t.Fatal("linearizable read succeeded on surviving minority member without quorum")
	}
	// Serializable local read still observes the last committed rev 1 intact.
	serCtx, cancelSer := context.WithTimeout(ctx, outageTimeout)
	serRes, serErr := survivorClient.Get(serCtx, rev1Keys.current, clientv3.WithSerializable())
	cancelSer()
	if serErr != nil || len(serRes.Kvs) != 1 {
		t.Fatalf("serializable read did not retain last committed intent: err=%v kvs=%d", serErr, len(serRes.Kvs))
	}

	// 2b. New global intent write is rejected without quorum.
	outageIntent := commitRequest(tenant, "forwarding-policy", "key-outage-rev-2", "egress-outage-v2")
	outageIntent.Precondition = controller.UpdateRevision
	outageIntent.ExpectedRevision = 1
	outageIntentReq := atomicRequest(outageIntent, grant)
	outageWriteCtx, cancelWrite := context.WithTimeout(ctx, outageTimeout)
	if got, err := survivorStore.CommitIntent(outageWriteCtx, outageIntentReq); err == nil {
		cancelWrite()
		t.Fatalf("CommitIntent succeeded without quorum: %+v", got)
	}
	cancelWrite()

	// 2c. Node CAS apply is rejected without quorum.
	outageNodeCtx, cancelNode := context.WithTimeout(ctx, outageTimeout)
	if got, err := survivorStore.sandboxApplyNodeEvent(outageNodeCtx, nodeReq); err == nil {
		cancelNode()
		t.Fatalf("sandboxApplyNodeEvent succeeded without quorum: %+v", got)
	}
	cancelNode()

	// 2d. Issuing a new egress directive is rejected without quorum.
	outageDirCtx, cancelDir := context.WithTimeout(ctx, outageTimeout)
	if got, err := survivorIssuer.Issue(outageDirCtx, EgressSwitchDirectiveRequest{
		TenantID: tenant, NodeID: nodeID, NamespaceID: nsID, ActorID: "operator",
		PlanHash: planHash, GroupID: groupID, Directive: domain.DefaultEgressSwitchDirective(),
		Pin:         &domain.EgressSwitchPin{GroupID: groupID, Position: 1, PlanHash: planHash, IssuedAt: time.Now().UTC()},
		OperationID: "outage-directive",
	}); err == nil {
		cancelDir()
		t.Fatalf("directive Issue succeeded without quorum: %+v", got)
	}
	cancelDir()

	// 2e. While quorum is lost, the local node keeps confirmed forwarding and
	// restricts local switching strictly to approved candidates.
	t0 := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	decide := func(state domain.EgressSwitchState, now time.Time, primaryPhase, backupPhase domain.EgressHealthPhase, pin *domain.EgressSwitchPin) (egressswitch.Decision, error) {
		return egressswitch.Decide(egressswitch.Input{
			TenantID: tenant, NodeID: nodeID, NamespaceID: nsID,
			PlanHash: planHash, GroupID: groupID,
			Directive: domain.DefaultEgressSwitchDirective(),
			Pin:       pin,
			Initial:   0,
			State:     state,
			Candidates: []egressswitch.Candidate{
				{Position: 0, EgressID: "primary", Phase: primaryPhase, ObservedAt: now, ChangedAt: now},
				{Position: 1, EgressID: "backup", Phase: backupPhase, ObservedAt: now, ChangedAt: now},
			},
			Now: now,
		})
	}
	// Confirmed forwarding on primary continues while primary is healthy.
	dHealthy, err := decide(domain.EgressSwitchState{}, t0, domain.EgressHealthHealthy, domain.EgressHealthHealthy, nil)
	if err != nil || dHealthy.Action != egressswitch.ActionNone || dHealthy.Position != 0 {
		t.Fatalf("healthy confirmed forwarding did not hold position 0: %+v %v", dHealthy, err)
	}
	// Suspect jitter does not switch away from confirmed primary.
	dSuspect, err := decide(dHealthy.NewState, t0.Add(5*time.Second), domain.EgressHealthSuspect, domain.EgressHealthHealthy, nil)
	if err != nil || dSuspect.Action != egressswitch.ActionNone || dSuspect.Position != 0 {
		t.Fatalf("suspect jitter moved forwarding away from primary: %+v %v", dSuspect, err)
	}
	// Primary down switches locally to the approved backup (position 1).
	dDown, err := decide(dSuspect.NewState, t0.Add(10*time.Second), domain.EgressHealthDown, domain.EgressHealthHealthy, nil)
	if err != nil || dDown.Action != egressswitch.ActionSwitch || dDown.Position != 1 || dDown.Observation == nil {
		t.Fatalf("primary down did not switch to approved backup: %+v %v", dDown, err)
	}
	if dDown.Observation.FromEgressID != "primary" || dDown.Observation.ToEgressID != "backup" || dDown.Observation.Sequence != 2 {
		t.Fatalf("unexpected local switch observation: %+v", dDown.Observation)
	}
	// Unapproved candidate pin (position 2 outside [0,1]) is rejected locally.
	if _, err := decide(dDown.NewState, t0.Add(12*time.Second), domain.EgressHealthDown, domain.EgressHealthHealthy, &domain.EgressSwitchPin{
		GroupID: groupID, Position: 2, PlanHash: planHash, IssuedAt: t0,
	}); !errors.Is(err, egressswitch.ErrEgressSwitch) {
		t.Fatalf("unapproved candidate pin was accepted during quorum loss: %v", err)
	}
	// All approved candidates down enters managed block instead of defaulting.
	dBlocked, err := decide(dDown.NewState, t0.Add(15*time.Second), domain.EgressHealthDown, domain.EgressHealthDown, nil)
	if err != nil || dBlocked.Action != egressswitch.ActionBlock {
		t.Fatalf("all approved candidates down did not block: %+v %v", dBlocked, err)
	}

	// Sign the approved local switch observation (seq 2: primary -> backup) and
	// confirm persisting it to etcd fails while quorum is lost.
	approvedSwitch, err := domain.SignEgressSwitchObservation(*dDown.Observation, nodePriv)
	if err != nil {
		t.Fatal(err)
	}
	outageObsCtx, cancelObs := context.WithTimeout(ctx, outageTimeout)
	if err := survivorStore.RecordEgressSwitchObservation(outageObsCtx, approvedSwitch); err == nil {
		cancelObs()
		t.Fatal("RecordEgressSwitchObservation succeeded without quorum")
	}
	cancelObs()

	// Phase 3: Restore quorum by resuming site-2 and site-3.
	for _, idx := range []int{1, 2} {
		if err := members[idx].process.Signal(syscall.SIGCONT); err != nil {
			t.Fatalf("SIGCONT %s: %v", members[idx].name, err)
		}
	}
	resumed = true
	recoveryCtx, cancelRecovery := context.WithTimeout(ctx, 45*time.Second)
	defer cancelRecovery()
	waitThreeSitesReady(t, recoveryCtx, clusterClient, members)

	// 3a. Verify rejected outage writes never landed and rev 1 is still current.
	outageKeys := keysFor(root, outageIntentReq, 2, makeWorkID(tenant, outageIntentReq.IdempotencyKey))
	if res, err := clusterClient.Get(recoveryCtx, outageKeys.idem); err != nil || len(res.Kvs) != 0 {
		t.Fatalf("rejected outage intent left idempotency record: err=%v kvs=%d", err, len(res.Kvs))
	}
	if res, err := clusterClient.Get(recoveryCtx, egressSwitchDirectiveKey(root, scope, planHash, groupID)); err != nil || len(res.Kvs) != 0 {
		t.Fatalf("rejected outage directive landed after recovery: err=%v kvs=%d", err, len(res.Kvs))
	}
	if replay, found, err := store.LookupReplay(recoveryCtx, rev1Req); err != nil || !found || replay != rev1 {
		t.Fatalf("pre-outage confirmed rev 1 lost after recovery: %+v found=%t err=%v", replay, found, err)
	}

	// 3b. A new valid intent revision 2 commits after quorum returns.
	rev2Req := commitRequest(tenant, "forwarding-policy", "key-rev-2", "egress-post-recovery-v2")
	rev2Req.Precondition = controller.UpdateRevision
	rev2Req.ExpectedRevision = 1
	rev2, err := store.CommitIntent(recoveryCtx, atomicRequest(rev2Req, grant))
	if err != nil || rev2.Revision != 2 {
		t.Fatalf("commit rev 2 after recovery: %+v %v", rev2, err)
	}

	// 3c. Stale intent install referencing superseded rev 1 is rejected.
	staleIntent := commitRequest(tenant, "forwarding-policy", "key-stale-install", "egress-stale-v1")
	staleIntent.Precondition = controller.UpdateRevision
	staleIntent.ExpectedRevision = 1
	if got, err := store.CommitIntent(recoveryCtx, atomicRequest(staleIntent, grant)); err == nil {
		t.Fatalf("stale intent install (ExpectedRevision=1 after rev=2) was accepted: %+v", got)
	}

	// 3d. Advance node operation once, then verify replaying the stale node CAS
	// request with superseded revisions is rejected.
	appliedNode, err := store.sandboxApplyNodeEvent(recoveryCtx, nodeReq)
	if err != nil || appliedNode.After.Phase != domain.NodeOperationPreparing {
		t.Fatalf("apply node event after recovery: %+v %v", appliedNode, err)
	}
	staleNode := nodeReq
	staleNode.EventID = "stale-event-after-recovery"
	if got, err := store.sandboxApplyNodeEvent(recoveryCtx, staleNode); err == nil || got != (sandboxNodeResult{}) {
		t.Fatalf("stale node install replayed after recovery: %+v %v", got, err)
	}

	// 3e. Record the approved local switch observation (seq 2), then confirm
	// older sequence (seq 1) and unapproved candidate (pos 2) are rejected.
	if err := store.RecordEgressSwitchObservation(recoveryCtx, approvedSwitch); err != nil {
		t.Fatalf("record approved outage switch after recovery: %v", err)
	}
	olderObs, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
		SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: tenant, NodeID: nodeID, NamespaceID: nsID,
		PlanHash: planHash, GroupID: groupID, Sequence: 1, ObservedAt: t0.Add(20 * time.Second).Format(time.RFC3339Nano),
		FromPosition: 1, ToPosition: 0, FromEgressID: "backup", ToEgressID: "primary",
		Reason: "candidate-recovered", Mode: domain.EgressSwitchAuto,
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthHealthy, FromObservedAt: t0, ToPhase: domain.EgressHealthHealthy, ToObservedAt: t0},
	}, nodePriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchObservation(recoveryCtx, olderObs); !errors.Is(err, ErrEgressSwitchExpired) {
		t.Fatalf("older switch observation was not rejected as expired: %v", err)
	}
	unapprovedObs, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
		SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: tenant, NodeID: nodeID, NamespaceID: nsID,
		PlanHash: planHash, GroupID: groupID, Sequence: 3, ObservedAt: t0.Add(25 * time.Second).Format(time.RFC3339Nano),
		FromPosition: 1, ToPosition: 2, FromEgressID: "backup", ToEgressID: "unapproved",
		Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: t0, ToPhase: domain.EgressHealthHealthy, ToObservedAt: t0},
	}, nodePriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEgressSwitchObservation(recoveryCtx, unapprovedObs); !errors.Is(err, domain.ErrEgressSwitch) {
		t.Fatalf("unapproved candidate switch observation was accepted: %v", err)
	}
	stored, _, err := store.EgressSwitchRecords(recoveryCtx, scope, planHash, groupID)
	if err != nil || stored.Observation.Sequence != 2 || stored.Observation.ToEgressID != "backup" {
		t.Fatalf("latest stored observation drifted: %+v %v", stored, err)
	}

	// 3f. Issue directive v1 after recovery; replaying stale/repeated v1 fails.
	dir1, err := issuer.Issue(recoveryCtx, EgressSwitchDirectiveRequest{
		TenantID: tenant, NodeID: nodeID, NamespaceID: nsID, ActorID: "operator",
		PlanHash: planHash, GroupID: groupID, Directive: domain.DefaultEgressSwitchDirective(),
		Pin:         &domain.EgressSwitchPin{GroupID: groupID, Position: 1, PlanHash: planHash, IssuedAt: time.Now().UTC()},
		OperationID: "post-recovery-dir-1",
	})
	if err != nil || dir1.Directive.Version != 1 {
		t.Fatalf("issue directive v1 after recovery: %+v %v", dir1, err)
	}
	if _, err := issuer.Issue(recoveryCtx, EgressSwitchDirectiveRequest{
		TenantID: tenant, NodeID: nodeID, NamespaceID: nsID, ActorID: "operator",
		PlanHash: planHash, GroupID: groupID, Directive: domain.DefaultEgressSwitchDirective(),
		Pin:         &domain.EgressSwitchPin{GroupID: groupID, Position: 0, PlanHash: planHash, IssuedAt: time.Now().UTC()},
		OperationID: "stale-dir-1", Version: 1,
	}); !errors.Is(err, ErrEgressSwitchDirectiveConflict) {
		t.Fatalf("stale directive version 1 was accepted: %v", err)
	}

	t.Log("quorum loss (2/3 SIGSTOP): global writes/reads rejected, confirmed forwarding held on primary, local switch limited to approved backup, unapproved candidate rejected, post-recovery stale installs rejected")
}
