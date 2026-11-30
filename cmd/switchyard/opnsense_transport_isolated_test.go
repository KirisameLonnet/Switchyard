//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

const pfReceiptFirst = "127.0.0.1:8555"
const pfReceiptSecond = "127.0.0.1:8557"

func opnsenseTransportFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-transport" || opnsenseAckLossFixture()
}

func opnsenseAckLossFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-ack-loss"
}

func opnsenseReportFixture() bool {
	return opnsenseTransportFixture() || opnsenseFollowFixture() || opnsenseReturnStageFixture()
}

func stageGuestReceiptConfig(t *testing.T, dir string, serverPEM []byte, machines serveTestMachineCertificates) {
	t.Helper()
	first := nodeReceiptEndpoint{
		Address: "10.0.2.2:8555", CAPEM: string(serverPEM), ServerName: "127.0.0.1",
	}
	if opnsenseAckLossFixture() {
		writeServeTestFile(t, filepath.Join(dir, "work-client-ca.pem"), []byte(machines.caPEM))
	}
	for _, peer := range []struct {
		name string
		cert tls.Certificate
	}{
		{"assigned", machines.authorized},
		{"unassigned", machines.bystander},
		{"other-scope", machines.unassigned},
		{"expired", machines.expired},
	} {
		key, err := x509.MarshalPKCS8PrivateKey(peer.cert.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := first
		endpoint.CertFile, endpoint.KeyFile = filepath.Join(dir, "work-"+peer.name+".pem"), filepath.Join(dir, "work-"+peer.name+"-key.pem")
		writeServeTestFile(t, endpoint.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.cert.Certificate[0]}))
		writeServeTestFile(t, endpoint.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
		clear(key)
		writeServeTestJSON(t, filepath.Join(dir, "work-"+peer.name+".json"), endpoint)
		if peer.name == "assigned" {
			if opnsenseAckLossFixture() {
				fault := endpoint
				fault.Address = "10.0.2.2:8559"
				writeServeTestJSON(t, filepath.Join(dir, "work-ack-loss.json"), fault)
			}
			_, port, _ := net.SplitHostPort(pfReceiptSecond)
			endpoint.Address = net.JoinHostPort("10.0.2.2", port)
			writeServeTestJSON(t, filepath.Join(dir, "work-replica.json"), endpoint)
			endpoint.ServerName = "untrusted.example.invalid"
			writeServeTestJSON(t, filepath.Join(dir, "work-wrong-server.json"), endpoint)
		}
	}
}

func verifyOPNsenseGuestTransport(t *testing.T, ctx context.Context, prefix string, intent *clientv3.Client,
	proof domain.SignedOPNsenseInstallation, checkConfirmed func(),
) {
	t.Helper()
	var fault *pfReceiptACKLossProxy
	if opnsenseAckLossFixture() {
		fault = startPFReceiptACKLossProxy(t, prefix, intent, proof)
	}
	writeServeTestFile(t, "/tmp/pf-report-start", []byte("start\n"))
	var acceptedRevision int64
	if fault != nil {
		acceptedRevision = verifyPFReceiptACKLost(t, ctx, fault, proof)
		checkConfirmed()
		writeServeTestFile(t, "/tmp/pf-ack-retry", []byte("retry\n"))
	}
	const observation = "/tmp/pf-reported-readiness.json"
	waitServeTestWithin(t, ctx, nil, 42*time.Second, "native OPNsense reports to both provisioned mTLS Work listeners", func() bool {
		_, err := os.Stat(observation)
		return err == nil
	})
	var readiness domain.SignedOPNsenseReadiness
	p := proof.Installation.Permit
	exact := []byte(testJSON(t, proof))
	if err := readAuthorizeInput(observation, &readiness, 16<<10); err != nil ||
		!reflect.DeepEqual(readiness.Observation.Permit, p) || readiness.Observation.ReceiptDigest != serveTestDigest(exact) ||
		readiness.Observation.RulesDigest != proof.Installation.RulesDigest ||
		readiness.Observation.ManagementDigest != proof.Installation.ManagementDigest {
		t.Fatalf("the native guest reported unrelated readiness: %v", err)
	}
	id := base64.RawURLEncoding.EncodeToString([]byte(p.OperationID))
	epoch := base64.RawURLEncoding.EncodeToString([]byte(p.AuthorityEpoch))
	transaction, err := intent.Txn(ctx).Then(
		clientv3.OpGet(prefix+"/opnsense-receipts/"+id), clientv3.OpGet(prefix+"/opnsense-confirmed"),
		clientv3.OpGet(prefix+"/opnsense-ready/"+epoch),
	).Commit()
	if err != nil || len(transaction.Responses) != 3 {
		t.Fatalf("cannot read actual receipt and readiness records: %v", err)
	}
	history := transaction.Responses[0].GetResponseRange().Kvs
	watermark := transaction.Responses[1].GetResponseRange().Kvs
	sample := transaction.Responses[2].GetResponseRange().Kvs
	if len(history) != 1 || len(watermark) != 1 || len(sample) != 1 ||
		history[0].CreateRevision != history[0].ModRevision || watermark[0].ModRevision != history[0].ModRevision ||
		sample[0].CreateRevision != sample[0].ModRevision || sample[0].ModRevision <= watermark[0].ModRevision ||
		!bytes.Equal(history[0].Value, exact) || !bytes.Equal(watermark[0].Value, exact) ||
		!bytes.Equal(sample[0].Value, []byte(testJSON(t, readiness))) {
		t.Fatal("cross-replica native reporting rewrote or corrupted the signed installation or readiness")
	}
	if fault != nil && (history[0].ModRevision != acceptedRevision || fault.requests.Load() != 1) {
		t.Fatal("ACK loss caused duplicate upstream attempts or changed the durable receipt during replay")
	}
	t.Log("actual OPNsense reported its installation and readiness over both official mTLS Work listeners; forged, foreign, expired and wrong-endpoint credentials were refused")
}
