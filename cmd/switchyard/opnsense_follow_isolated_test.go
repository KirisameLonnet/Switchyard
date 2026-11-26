//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func opnsenseFollowFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-follow" || opnsenseFollowExpiryFixture() || opnsenseFollowConflictFixture()
}

func opnsenseFollowExpiryFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-follow-expiry"
}

func opnsenseFollowConflictFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-follow-conflict"
}

func verifyOPNsenseAutomaticAssignment(t *testing.T, ctx context.Context, config serveConfig, intent, authority *clientv3.Client,
	first, second *http.Client, work *v1.GetCommitWorkResponse, rule domain.OPNsenseFilterRule, prefix, resource string,
) {
	t.Helper()
	var assignment etcd.OPNsenseAssignment
	waitServeTestWithin(t, ctx, nil, 15*time.Second, "scoped assignment from the two official coordinators", func() bool {
		rows, err := intent.Get(ctx, prefix+"/opnsense-current")
		if err != nil || len(rows.Kvs) != 1 {
			return false
		}
		return json.Unmarshal(rows.Kvs[0].Value, &assignment) == nil
	})
	p := assignment.Permit
	if !strings.HasPrefix(p.OperationID, "opnsense-auto-") || p.NodeFence != 1 || p.TargetRevision != work.Revision ||
		p.ExpectedCurrentRevision != 0 || p.ReleaseWorkID != work.WorkId || p.PlanHash != work.PlanHash ||
		p.ArtifactDigest != work.ArtifactDigest || p.AuthorityEpoch != config.Recovery.Epoch ||
		!reflect.DeepEqual(p.Leases, []domain.OPNsenseRuleLease{{UUID: rule.UUID, Lease: rule.Lease}}) ||
		compiler.VerifyOPNsenseNodeArtifact(assignment.Artifact, p.TenantID, p.NodeID, p.NamespaceID, p.PlanHash) != nil {
		t.Fatal("coordinator issued an unexpected native OPNsense scope")
	}
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	count := 1
	if opnsenseFollowExpiryFixture() {
		original := p
		expiry, err := time.Parse(time.RFC3339, original.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		waitServeTestWithin(t, ctx, nil, 110*time.Second, "real expiry and new fence before the first node has started", func() bool {
			rows, err := intent.Get(ctx, prefix+"/opnsense-current")
			return err == nil && len(rows.Kvs) == 1 && json.Unmarshal(rows.Kvs[0].Value, &assignment) == nil &&
				assignment.Permit.NodeFence > original.NodeFence
		})
		p = assignment.Permit
		next := original
		next.OperationID, next.NodeFence, next.ExpiresAt = p.OperationID, p.NodeFence, p.ExpiresAt
		if time.Now().Before(expiry) || p.NodeFence != original.NodeFence+1 || p.OperationID == original.OperationID || !reflect.DeepEqual(next, p) {
			t.Fatal("the coordinator did not renew only the expired unconfirmed first assignment")
		}
		oldKey := prefix + "/opnsense-operations/" + encode(original.OperationID)
		watermark := prefix + "/opnsense-confirmed"
		rows, err := intent.Txn(ctx).Then(clientv3.OpGet(oldKey), clientv3.OpGet(watermark)).Commit()
		var oldAssignment etcd.OPNsenseAssignment
		if err != nil || len(rows.Responses) != 2 || len(rows.Responses[0].GetResponseRange().Kvs) != 1 ||
			json.Unmarshal(rows.Responses[0].GetResponseRange().Kvs[0].Value, &oldAssignment) != nil ||
			!reflect.DeepEqual(oldAssignment.Permit, original) || len(rows.Responses[1].GetResponseRange().Kvs) != 0 {
			t.Fatal("renewal rewrote the original operation or manufactured installed state")
		}
		count = 2
		t.Log("actual permit expired before the native node first started; both coordinators retained the original and issued one fresh fence for the same unconfirmed Work")
	}
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+encode(config.Recovery.Epoch))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head", resource, resource+"-compilation-inputs-generation",
		prefix+"/opnsense-current", prefix+"/opnsense-operations/"+encode(p.OperationID),
		prefix+"/opnsense-receipts/"+encode(p.OperationID), prefix+"/opnsense-confirmed")
	req := etcd.OPNsensePlanRequest{NodeRecoveryScope: p.NodeRecoveryScope, OperationID: p.OperationID,
		NodeFence: p.NodeFence, ExpectedCurrentRevision: p.ExpectedCurrentRevision, Leases: p.Leases}
	verifyOPNsenseGuestPreparation(t, ctx, req, p.PlanHash)
	verifyOPNsenseGuestReceipt(t, ctx, "", "", prefix, intent, first, second, p)
	operations, err := intent.Get(ctx, prefix+"/opnsense-operations/", clientv3.WithPrefix())
	if err != nil || len(operations.Kvs) != count {
		t.Fatalf("competing replicas did not share one immutable operation per fence: %v", err)
	}
	for _, row := range operations.Kvs {
		if row.CreateRevision != row.ModRevision {
			t.Fatal("a PF operation history was rewritten")
		}
	}
}

func verifyOPNsenseFollowing(t *testing.T, ctx context.Context, prefix string, intent *clientv3.Client, proof domain.SignedOPNsenseInstallation,
	checkWork func(v1.RoutedInstallationPhase),
) {
	t.Helper()
	p := proof.Installation.Permit
	operation := base64.RawURLEncoding.EncodeToString([]byte(p.OperationID))
	epoch := base64.RawURLEncoding.EncodeToString([]byte(p.AuthorityEpoch))
	history, watermark, ready := prefix+"/opnsense-receipts/"+operation, prefix+"/opnsense-confirmed", prefix+"/opnsense-ready/"+epoch
	initial, err := intent.Txn(ctx).Then(clientv3.OpGet(history), clientv3.OpGet(watermark), clientv3.OpGet(ready)).Commit()
	if err != nil || len(initial.Responses) != 3 {
		t.Fatalf("could not verify receipt outage before follower restart: %v", err)
	}
	for _, response := range initial.Responses {
		if len(response.GetResponseRange().Kvs) != 0 {
			t.Fatal("a verified local operation appeared centrally confirmed while the report endpoint was unavailable")
		}
	}
	writeServeTestFile(t, "/tmp/pf-follow-resume", []byte("resume\n"))
	waitServeTestWithin(t, ctx, nil, 34*time.Second, "automatic native activation receipt and first readiness", func() bool {
		_, err := os.Stat("/tmp/pf-follow-ready")
		return err == nil
	})
	read := func() (domain.SignedOPNsenseReadiness, *mvccpb.KeyValue) {
		t.Helper()
		rows, err := intent.Txn(ctx).Then(clientv3.OpGet(history), clientv3.OpGet(watermark), clientv3.OpGet(ready)).Commit()
		if err != nil || len(rows.Responses) != 3 {
			t.Fatalf("automatic OPNsense readback failed: %v", err)
		}
		h, w, r := rows.Responses[0].GetResponseRange().Kvs, rows.Responses[1].GetResponseRange().Kvs, rows.Responses[2].GetResponseRange().Kvs
		var sample domain.SignedOPNsenseReadiness
		exact := []byte(testJSON(t, proof))
		if len(h) != 1 || len(w) != 1 || len(r) != 1 || !bytes.Equal(h[0].Value, exact) || !bytes.Equal(w[0].Value, exact) ||
			h[0].ModRevision != h[0].CreateRevision || w[0].ModRevision != h[0].ModRevision || r[0].ModRevision <= w[0].ModRevision ||
			json.Unmarshal(r[0].Value, &sample) != nil || !reflect.DeepEqual(sample.Observation.Permit, p) ||
			sample.Observation.ReceiptDigest != serveTestDigest(exact) || !sample.Observation.FreshAt(time.Now()) {
			t.Fatal("the follower did not replay the durable proof and publish a fresh native readiness sample")
		}
		return sample, r[0]
	}
	first, row := read()
	waitServeTestWithin(t, ctx, nil, 25*time.Second, "a fresh sample published automatically without a new Work revision", func() bool {
		replies, err := intent.Get(ctx, ready)
		return err == nil && len(replies.Kvs) == 1 && replies.Kvs[0].ModRevision > row.ModRevision
	})
	renewed, _ := read()
	if !renewed.Observation.Time().After(first.Observation.Time()) {
		t.Fatal("the follower extended an old readiness sample without observing native state again")
	}
	if opnsenseFollowConflictFixture() {
		const confirmed = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
		checkWork(confirmed)
		conflictKey := prefix + "/opnsense-conflict/" + epoch
		writeServeTestFile(t, "/tmp/pf-follow-edit", []byte("operator edit\n"))
		waitServeTestWithin(t, ctx, nil, 32*time.Second, "stable managed gateway drift and its actual native packet result", func() bool {
			_, err := os.Stat("/tmp/pf-follow-conflicted")
			return err == nil
		})
		rows, err := intent.Txn(ctx).Then(clientv3.OpGet(ready), clientv3.OpGet(conflictKey)).Commit()
		if err != nil || len(rows.Responses) != 2 {
			t.Fatalf("cannot read the active OPNsense conflict: %v", err)
		}
		active := rows.Responses[1].GetResponseRange().Kvs
		var conflict domain.SignedOPNsenseConflict
		if len(rows.Responses[0].GetResponseRange().Kvs) != 0 || len(active) != 1 ||
			json.Unmarshal(active[0].Value, &conflict) != nil || !reflect.DeepEqual(conflict.Observation.Permit, p) ||
			conflict.Observation.ReceiptDigest != serveTestDigest([]byte(testJSON(t, proof))) ||
			!conflict.Observation.Time().After(renewed.Observation.Time()) {
			t.Fatal("a real managed native conflict did not atomically withdraw readiness")
		}
		conflictHistory := conflictKey + "/history/" + serveTestDigest(active[0].Value)
		readHistory := func() bool {
			record, err := intent.Get(ctx, conflictHistory)
			return err == nil && len(record.Kvs) == 1 && record.Kvs[0].CreateRevision == active[0].ModRevision &&
				record.Kvs[0].ModRevision == active[0].ModRevision && bytes.Equal(record.Kvs[0].Value, active[0].Value)
		}
		if !readHistory() {
			t.Fatal("OPNsense conflict does not have an exact atomic history")
		}
		checkWork(v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFLICTED)
		writeServeTestFile(t, "/tmp/pf-follow-restore", []byte("operator restore\n"))
		waitServeTestWithin(t, ctx, nil, 32*time.Second, "native operator restoration and newly observed readiness", func() bool {
			_, err := os.Stat("/tmp/pf-follow-restored")
			return err == nil
		})
		fresh, _ := read()
		removed, err := intent.Get(ctx, conflictKey)
		if err != nil || len(removed.Kvs) != 0 || !fresh.Observation.Time().After(conflict.Observation.Time()) || !readHistory() {
			t.Fatal("restoration did not publish a newer valid sample while retaining conflict history")
		}
		checkWork(confirmed)
		t.Log("native OPNsense operator edit changed real TCP egress, the follower signed its conflict, both Work replicas withdrew readiness, and native restoration refreshed it in place")
	}
	writeServeTestFile(t, "/tmp/pf-follow-finish", []byte("finish\n"))
	waitServeTestWithin(t, ctx, nil, 10*time.Second, "native readback stayed unchanged during reporting and renewal", func() bool {
		_, err := os.Stat("/tmp/pf-follow-finished")
		return err == nil
	})
	t.Log("two formal coordinators shared one automatically issued permit, native follower persisted a pending signature across process death and renewed readiness after exact recovery")
}
