//go:build switchyard_isolated_test

package s3release

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func TestIsolatedReleaseObjects(t *testing.T) {
	fixture := os.Getenv("SWITCHYARD_S3_FIXTURE")
	if fixture == "" {
		t.Skip("requires the isolated S3 fixture")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("S3 fixture must run on its own loopback")
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatalf("could not read fixture file %s", name)
		}
		return string(data)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(read("ca.pem"))) {
		t.Fatal("invalid fixture trust root")
	}
	const endpoint, region, bucket = "https://127.0.0.1:9443", "us-east-1", "switchyard-fixture"
	keys := aws.Credentials{AccessKeyID: read("access"), SecretAccessKey: read("secret")}
	store, err := New(endpoint, region, bucket, keys, roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	content := bytes.Repeat([]byte{'w'}, 737886)
	ref := Reference{TenantID: "tenant-a", ResourceID: "policy", SHA256: digest(content), Size: len(content)}
	statuses := make(chan int, 2)
	first := withFixtureTransport(store, func(request *http.Request, base http.RoundTripper) (*http.Response, error) {
		response, err := base.RoundTrip(request)
		if request.Method == http.MethodPut && err == nil {
			statuses <- response.StatusCode
		}
		return response, err
	})
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- first.Stage(ctx, ref, content) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if len(statuses) != 2 {
		t.Fatal("both writers must reach real S3")
	}
	gotStatuses := []int{<-statuses, <-statuses}
	sort.Ints(gotStatuses)
	if gotStatuses[0] != http.StatusOK || gotStatuses[1] != http.StatusPreconditionFailed {
		t.Fatalf("S3 conditional writer status %v", gotStatuses)
	}
	if raw, err := store.Read(ctx, ref); err != nil || !bytes.Equal(raw, content) {
		t.Fatal("fresh reader failed to recover exact large bytes")
	}
	t.Log("actual HTTPS S3 returned one 200 and one 412; both calls verified 737886 exact bytes")

	for _, foreign := range []Reference{
		{TenantID: "tenant-b", ResourceID: ref.ResourceID, SHA256: ref.SHA256, Size: ref.Size},
		{TenantID: ref.TenantID, ResourceID: "other", SHA256: ref.SHA256, Size: ref.Size},
		{TenantID: ref.TenantID, ResourceID: ref.ResourceID, SHA256: ref.SHA256, Size: ref.Size - 1},
	} {
		if raw, err := store.Read(ctx, foreign); raw != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("foreign or ill-sized object released bytes")
		}
	}
	oversized := ref
	oversized.Size = MaxBytes + 1
	if raw, err := store.Read(ctx, oversized); raw != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized reference accepted")
	}
	for _, check := range []struct {
		keys  aws.Credentials
		roots *x509.CertPool
	}{
		{aws.Credentials{AccessKeyID: "unassigned-fixture-key", SecretAccessKey: strings.Repeat("x", 40)}, roots},
		{aws.Credentials{AccessKeyID: keys.AccessKeyID, SecretAccessKey: keys.SecretAccessKey, CanExpire: true, Expires: time.Unix(1, 0)}, roots},
		{keys, x509.NewCertPool()},
	} {
		untrusted, err := New(endpoint, region, bucket, check.keys, check.roots)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(untrusted.CloseIdleConnections)
		if raw, err := untrusted.Read(ctx, ref); raw != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("untrusted certificate or signing credential released bytes")
		}
	}

	dropped := false
	missingResponse := withFixtureTransport(store, func(request *http.Request, base http.RoundTripper) (*http.Response, error) {
		response, err := base.RoundTrip(request)
		if err == nil && request.Method == http.MethodPut && response.StatusCode == http.StatusOK && !dropped {
			dropped = true
			response.Body.Close()
			return nil, io.ErrUnexpectedEOF
		}
		return response, err
	})
	retry := ref
	retry.ResourceID = "lost-response"
	if err := missingResponse.Stage(ctx, retry, content); err != nil || !dropped {
		t.Fatalf("did not recover the real committed response loss: %v", err)
	}
	if raw, err := store.Read(ctx, retry); err != nil || !bytes.Equal(raw, content) {
		t.Fatal("a fresh reader could not recover the object after response loss")
	}

	corrupt := ref
	corrupt.ResourceID = "wrong-digest"
	corruptBytes := bytes.Repeat([]byte{'x'}, corrupt.Size)
	if err := fixturePutAtKey(ctx, store, corrupt, corruptBytes); err != nil {
		t.Fatal(err)
	}
	if raw, err := store.Read(ctx, corrupt); raw != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("same-size corrupted object released bytes")
	}
	if err := store.Stage(ctx, corrupt, content); !errors.Is(err, ErrUnavailable) {
		t.Fatal("conditionally existing corrupted object was accepted or overwritten")
	}
	response, err := store.request(ctx, http.MethodGet, corrupt, nil)
	if err != nil {
		t.Fatal("could not inspect the fixture's stored bytes")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(corrupt.Size)+1))
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(raw, corruptBytes) {
		t.Fatal("conditional write changed the deliberately corrupted object")
	}
	t.Log("real S3 response loss recovered from stored bytes; other scope, bad credentials, untrusted TLS, size and digest mismatches withheld bytes")
}

type fixtureRoundTrip func(*http.Request) (*http.Response, error)

func (f fixtureRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func withFixtureTransport(store *Store, wrap func(*http.Request, http.RoundTripper) (*http.Response, error)) *Store {
	copy := *store
	client := *store.writeClient
	base := client.Transport
	client.Transport = fixtureRoundTrip(func(request *http.Request) (*http.Response, error) { return wrap(request, base) })
	copy.writeClient = &client
	return &copy
}

func fixturePutAtKey(ctx context.Context, store *Store, ref Reference, data []byte) error {
	endpoint := store.endpoint
	endpoint.Path = "/" + store.bucket + "/" + ref.key()
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint.String(), bytes.NewReader(data))
	if err != nil {
		return err
	}
	digest := digest(data)
	request.Header.Set("X-Amz-Content-Sha256", digest)
	request.Header.Set("If-None-Match", "*")
	if err := store.signer.SignHTTP(ctx, store.credentials, request, digest, "s3", store.region, time.Now()); err != nil {
		return err
	}
	response, err := store.writeClient.Do(request)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("could not seed the fixture's corrupt object")
	}
	return nil
}
