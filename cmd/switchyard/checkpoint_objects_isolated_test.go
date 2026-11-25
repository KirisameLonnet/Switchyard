//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	clientv3 "go.etcd.io/etcd/client/v3"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/s3release"
)

func serveTestExternalCheckpoint(t *testing.T, ctx context.Context, dir, withoutReader string, config serveConfig,
	authority, intent *clientv3.Client, storage *serveTestReleaseStorage, latest *v1.GetCommitWorkResponse) {
	t.Helper()
	checkpointFile := filepath.Join(dir, "checkpoint-with-release-objects.json")
	writeServeTestJSON(t, checkpointFile, authorityCheckpointConfig{
		maintenanceConfig: maintenanceConfig{Intent: config.ETCD, Recovery: config.Recovery}, ReleaseObjects: storage.config,
	})
	capture := func(file string, accept bool) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "checkpoint-authority", "--config", file).CombinedOutput()
		if (err == nil) != accept || !accept && !bytes.Contains(out, []byte(etcd.ErrCheckpointRelease.Error())) {
			t.Fatalf("formal external checkpoint: %v (%s), expected valid=%v", err, out, accept)
		}
		return out
	}
	capture(withoutReader, false)
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	key := config.ETCD.Root + "/tenants/" + encode(latest.TenantId) + "/work/" + encode(latest.WorkId) + "-release"
	rows, err := intent.Get(ctx, key)
	var manifest struct {
		ObjectSize int    `json:"object_size"`
		Digest     string `json:"object_digest"`
	}
	if err != nil || len(rows.Kvs) != 1 || json.Unmarshal(rows.Kvs[0].Value, &manifest) != nil || manifest.Digest != latest.ArtifactDigest {
		t.Fatal("the actual release did not have a sealed external manifest")
	}
	reference := s3release.Reference{TenantID: latest.TenantId, ResourceID: latest.ResourceId, SHA256: manifest.Digest, Size: manifest.ObjectSize}
	objects, err := openReleaseObjects(storage.config)
	if err != nil {
		t.Fatal(err)
	}
	defer objects.CloseIdleConnections()
	bytesBefore, err := objects.Read(ctx, reference)
	if err != nil {
		t.Fatal(err)
	}
	mutateServeTestRelease(t, ctx, storage, reference, http.MethodDelete, nil)
	capture(checkpointFile, false)
	mutateServeTestRelease(t, ctx, storage, reference, http.MethodPut, bytes.Repeat([]byte("x"), reference.Size))
	capture(checkpointFile, false)
	checkpointKey := config.Recovery.HeadKey + "/checkpoints/" + encode(config.Recovery.Epoch)
	if rows, err := authority.Get(ctx, checkpointKey); err != nil || len(rows.Kvs) != 0 {
		t.Fatal("unverified bytes recorded an independent checkpoint")
	}
	mutateServeTestRelease(t, ctx, storage, reference, http.MethodPut, bytesBefore)
	first := capture(checkpointFile, true)
	if second := capture(checkpointFile, true); !bytes.Equal(first, second) {
		t.Fatal("the external checkpoint identity changed on exact replay")
	}
	t.Log("official sealing refused absent credentials, a deleted object and same-length corruption, then accepted the exact restored bytes and replayed one independent checkpoint")
}

func mutateServeTestRelease(t *testing.T, ctx context.Context, storage *serveTestReleaseStorage, ref s3release.Reference, method string, content []byte) {
	t.Helper()
	if !ref.Valid() {
		t.Fatal("invalid isolated release reference")
	}
	config := storage.config
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(config.CAPEM)) {
		t.Fatal("missing isolated storage trust root")
	}
	url := config.Endpoint + "/" + config.Bucket + "/switchyard/releases/v1/" + serveTestDigest([]byte(ref.TenantID)) + "/" +
		serveTestDigest([]byte(ref.ResourceID)) + "/" + ref.SHA256
	request, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	digest := serveTestDigest(content)
	request.Header.Set("X-Amz-Content-Sha256", digest)
	signer := v4.NewSigner(func(options *v4.SignerOptions) { options.DisableURIPathEscaping = true })
	credentials := aws.Credentials{AccessKeyID: storage.credentials.AccessKeyID, SecretAccessKey: storage.credentials.SecretAccessKey}
	if err := signer.SignHTTP(ctx, credentials, request, digest, "s3", config.Region, time.Now()); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		t.Fatalf("isolated administrative S3 %s returned %d", method, response.StatusCode)
	}
}
