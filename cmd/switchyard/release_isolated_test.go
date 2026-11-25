//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func registerServeCompilation(t *testing.T, ctx context.Context, dir string, config serveConfig, tenant string, generation uint64) {
	t.Helper()
	registerServeCompilationInputs(t, ctx, dir, config, serveCompilationInputs(tenant, generation, "v1.1.7", strings.Repeat("a", 64)))
}

func serveCompilationInputs(tenant string, generation uint64, nftVersion, baseDigest string) domain.CompilationInputs {
	snapshot := func(kind domain.SnapshotKind, raw string) domain.Snapshot {
		raw = strings.ReplaceAll(raw, "tenant-a", tenant)
		return domain.Snapshot{Kind: kind, Version: "fixture-v1", Digest: serveTestDigest([]byte(raw)), Content: []byte(raw)}
	}
	return domain.CompilationInputs{
		TenantID: tenant, ResourceID: "policy", Generation: generation,
		Inventory:    snapshot(domain.SnapshotInventory, `{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"tenant-a","subjectId":"managed","nodeId":"router","namespaceId":"test-router","interface":"lan","sources":["192.0.2.2/32","2001:db8:1::2/128"]}]}`),
		Capabilities: snapshot(domain.SnapshotCapabilities, fmt.Sprintf(`{"schemaVersion":"switchyard.compile-capabilities.v1","nodes":[{"nodeId":"router","namespaceId":"test-router","platform":"linux","nftVersion":%q,"inetForward":true,"ownerTenant":"tenant-a","leaseId":"fixture-lease","table":"switchyard_test","chain":"tenant_a","baseDigest":%q}]}`, nftVersion, baseDigest)),
		Sources:      snapshot(domain.SnapshotSources, `{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant-a","sources":[]}`),
	}
}

func registerServeCompilationInputs(t *testing.T, ctx context.Context, dir string, config serveConfig, record domain.CompilationInputs) {
	t.Helper()
	operator := filepath.Join(dir, "compilation-operator.json")
	file := filepath.Join(dir, "compilation-inputs.json")
	writeServeTestJSON(t, operator, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	writeServeTestJSON(t, file, record)
	for i := 0; i < 2; i++ {
		command := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config", operator, "--inputs", file)
		if data, err := command.CombinedOutput(); err != nil {
			t.Fatalf("compilation registration attempt %d: %v (%s)", i+1, err, data)
		}
	}
	record.Sources.Version = "conflicting"
	writeServeTestJSON(t, file, record)
	if err := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config", operator, "--inputs", file).Run(); err == nil {
		t.Fatal("operator rewrote the same input generation")
	}
}

type discardReleaseResponse struct {
	base http.RoundTripper
	seen bool
}

func (d *discardReleaseResponse) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := d.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		return nil, err
	}
	d.seen = response.StatusCode == http.StatusOK
	return nil, errors.New("fixture discarded the first response at the transport")
}

func serveTestAtomicRelease(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client, first, second *http.Client, replica serveTestReplica) {
	t.Helper()
	const previewPath = "/v1/intent:preview"
	const submitPath = "/v1/intent:submit"
	const readPath = "/v1/current-intent?tenantId=tenant-a&resourceId=policy"
	base := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`
	encoded := func(value string) string { return base64.StdEncoding.EncodeToString([]byte(value)) }
	precondition := func(body map[string]any, revision string) {
		if revision == "" {
			body["createIfAbsent"] = true
		} else {
			body["expectedRevision"] = revision
		}
	}
	preview := func(client *http.Client, tenant, revision, intent string, expected int) string {
		t.Helper()
		body := map[string]any{"tenantId": tenant, "resourceId": "policy", "candidate": encoded(intent)}
		precondition(body, revision)
		code, data := serveTestRequest(t, ctx, client, http.MethodPost, previewPath, []byte(testJSON(t, body)), true)
		if code != expected {
			t.Fatalf("preview wanted status %d, got %d, body %s", expected, code, data)
		}
		if code == http.StatusPreconditionFailed {
			assertCompileDiagnostic(t, data, "unsupported-capability", "intent.defaultAction", "")
		}
		if code == http.StatusForbidden && bytes.Contains(data, []byte("compileCode")) {
			t.Fatal("denied preview returned a compilation diagnostic")
		}
		if expected != http.StatusOK {
			return ""
		}
		var response v1.PreviewIntentResponse
		if protojson.Unmarshal(data, &response) != nil || response.GetCandidateDigest() != serveTestDigest([]byte(intent)) ||
			len(response.GetPlanHash()) != 64 || response.GetTenantId() != tenant || response.GetResourceId() != "policy" ||
			(revision != "") != (response.GetDifference() != nil) {
			t.Fatal("preview did not return a bound candidate and plan")
		}
		return response.GetPlanHash()
	}
	submission := func(revision, id, intent, hash string) []byte {
		body := map[string]any{"tenantId": "tenant-a", "resourceId": "policy", "requestId": id, "idempotencyKey": id, "intentJson": encoded(intent)}
		precondition(body, revision)
		if hash != "" {
			body["planHash"] = hash
		}
		return []byte(testJSON(t, body))
	}
	submit := func(client *http.Client, data []byte, expected int) *v1.SubmitIntentResponse {
		t.Helper()
		code, body := serveTestRequest(t, ctx, client, http.MethodPost, submitPath, data, true)
		if code != expected {
			t.Fatalf("submit wanted status %d, got %d, body %s", expected, code, body)
		}
		if code == http.StatusPreconditionFailed {
			assertCompileDiagnostic(t, body, "unsupported-capability", "intent.defaultAction", "")
		}
		if code == http.StatusForbidden && bytes.Contains(body, []byte("compileCode")) {
			t.Fatal("denied submit returned a compilation diagnostic")
		}
		var result v1.SubmitIntentResponse
		if code == http.StatusOK && (protojson.Unmarshal(body, &result) != nil || result.GetWorkId() == "" || result.GetRevision() == 0) {
			t.Fatal("missing durable work reference")
		}
		return &result
	}
	readWork := func(client *http.Client, tenant, id string, expected int) *v1.GetCommitWorkResponse {
		t.Helper()
		path := "/v1/commit-work?tenantId=" + tenant + "&resourceId=policy&workId=" + id
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, path, nil, false)
		if code != expected {
			t.Fatalf("work wanted status %d, got %d, body %s", expected, code, body)
		}
		var result v1.GetCommitWorkResponse
		if code == http.StatusOK && protojson.Unmarshal(body, &result) != nil {
			t.Fatal("invalid work response")
		}
		return &result
	}
	registerServeCompilation(t, ctx, dir, config, "tenant-a", 1)
	hash1 := preview(first, "tenant-a", "", base, http.StatusOK)
	if hash1 != preview(second, "tenant-a", "", base, http.StatusOK) {
		t.Fatal("replicas disagreed on frozen input")
	}
	preview(second, "tenant-b", "", strings.Replace(base, "tenant-a", "tenant-b", 1), http.StatusForbidden)
	submit(second, submission("", "missing", base, ""), http.StatusConflict)
	submit(second, submission("", "forged", base, strings.Repeat("0", 64)), http.StatusConflict)
	submit(second, bytes.Replace(submission("", "foreign", base, hash1), []byte(`"tenantId":"tenant-a"`), []byte(`"tenantId":"tenant-b"`), 1), http.StatusForbidden)
	unsupported := strings.Replace(base, `"kind":"block"`, `"kind":"route","egress":"unproven"`, 1)
	preview(first, "tenant-a", "", unsupported, http.StatusPreconditionFailed)
	submit(second, submission("", "unsupported", unsupported, hash1), http.StatusPreconditionFailed)
	t.Log("actual preview and submit returned the same stable capability diagnostic; denied tenant requests disclosed no diagnostic")
	registerServeCompilation(t, ctx, dir, config, "tenant-a", 2)
	submit(second, submission("", "stale", base, hash1), http.StatusConflict)
	tally, err := store.Get(ctx, config.ETCD.Root+"/tenants/"+base64.RawURLEncoding.EncodeToString([]byte("tenant-a"))+"/work/", clientv3.WithPrefix(), clientv3.WithCountOnly())
	if err != nil || tally.Count != 0 {
		t.Fatal("rejected or preview-only request created work")
	}
	hash2 := preview(second, "tenant-a", "", base, http.StatusOK)
	if hash2 == hash1 {
		t.Fatal("a different input generation reused the stale PlanHash")
	}
	t.Log("preview is deterministic across real replicas; missing, forged, stale, foreign and unsupported plans were rejected without persistent work")
	createRequest := submission("", "discarded-reply", base, hash2)
	discard := &discardReleaseResponse{base: first.Transport}
	dropped := &http.Client{Transport: discard, Jar: first.Jar, Timeout: first.Timeout}
	if _, _, err := serveTestExchange(ctx, dropped, http.MethodPost, submitPath, createRequest, true); err == nil || !discard.seen {
		t.Fatal("fixture failed to discard a successful actual response")
	}
	created := submit(second, createRequest, http.StatusOK)
	if created.Revision != 1 {
		t.Fatal("retry did not return the initial version")
	}
	submit(second, submission("", "discarded-reply", base, hash1), http.StatusConflict)
	changed := strings.Replace(base, `"rules":[]`, `"rules":[{"id":"different","order":1,"match":{},"action":{"kind":"block"}}]`, 1)
	freshHash := preview(second, "tenant-a", "1", changed, http.StatusOK)
	code, conflict := serveTestRequest(t, ctx, second, http.MethodPost, submitPath,
		submission("1", "discarded-reply", changed, freshHash), true)
	if code != http.StatusConflict || !bytes.Contains(conflict, []byte(`"reason":"IDEMPOTENCY_CONFLICT"`)) {
		t.Fatalf("changed payload with current preview and CAS wanted IDEMPOTENCY_CONFLICT, got %d %s", code, conflict)
	}
	if code, reply := serveTestRequest(t, ctx, first, http.MethodGet, readPath, nil, false); code != http.StatusOK ||
		!bytes.Contains(reply, []byte(`"revision":"1"`)) {
		t.Fatal("changed payload for the same key advanced the authoritative revision")
	}
	t.Log("a different candidate with a current PlanHash and valid CAS returned IDEMPOTENCY_CONFLICT without a new revision")
	found := readWork(second, "tenant-a", created.WorkId, http.StatusOK)
	if found.Revision != 1 || found.PlanHash != hash2 || len(found.ArtifactDigest) != 64 {
		t.Fatal("durable Work did not verify the published artifact")
	}
	blockInputs := serveCompilationInputs("tenant-a", 2, "v1.1.7", strings.Repeat("a", 64))
	compileFiles := []struct {
		name, version string
		content       []byte
	}{
		{"intent", "resource-" + serveTestDigest([]byte(blockInputs.ResourceID)) + ".1.2", []byte(base)},
		{"inventory", blockInputs.Inventory.Version, blockInputs.Inventory.Content},
		{"capabilities", blockInputs.Capabilities.Version, blockInputs.Capabilities.Content},
		{"rule-sources", blockInputs.Sources.Version, blockInputs.Sources.Content},
	}
	compileArgs := []string{"compile", "--tenant", blockInputs.TenantID, "--compiler-version", "switchyard.linux-block.release.v1"}
	for _, input := range compileFiles {
		path := filepath.Join(dir, "block-reproducibility-"+input.name+".json")
		writeServeTestFile(t, path, input.content)
		compileArgs = append(compileArgs, "--"+input.name, path, "--"+input.name+"-version", input.version)
	}
	artifactKey := config.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(blockInputs.TenantID)) +
		"/work/" + base64.RawURLEncoding.EncodeToString([]byte(created.WorkId)) + "-release"
	artifact, err := store.Get(ctx, artifactKey)
	var release struct {
		Artifact []byte
	}
	if err != nil || len(artifact.Kvs) != 1 || json.Unmarshal(artifact.Kvs[0].Value, &release) != nil ||
		serveTestDigest(release.Artifact) != found.ArtifactDigest {
		t.Fatal("could not verify the persisted native block artifact")
	}
	assertOfflineRelease(t, ctx, compileArgs, release.Artifact)
	readArtifact := func(client *http.Client, tenant, resource, id string, expected int) *v1.GetCommitWorkArtifactResponse {
		t.Helper()
		path := "/v1/commit-work/artifact?tenantId=" + tenant + "&resourceId=" + resource + "&workId=" + id
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, serveTestOrigin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil || response.StatusCode != expected || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("artifact returned HTTP %d with cache policy %q, wanted %d: %v", response.StatusCode, response.Header.Get("Cache-Control"), expected, err)
		}
		if expected != http.StatusOK {
			if bytes.Contains(raw, []byte(`"artifact":`)) || bytes.Contains(raw, []byte(found.ArtifactDigest)) {
				t.Fatal("rejected download disclosed release content")
			}
			return nil
		}
		var result v1.GetCommitWorkArtifactResponse
		if protojson.Unmarshal(raw, &result) != nil || result.TenantId != tenant || result.ResourceId != resource ||
			result.WorkId != id || serveTestDigest(result.Artifact) != result.ArtifactDigest {
			t.Fatal("download did not preserve the exact scope and bytes")
		}
		return &result
	}
	for _, client := range []*http.Client{first, second} {
		download := readArtifact(client, "tenant-a", "policy", created.WorkId, http.StatusOK)
		if download.Revision != 1 || download.PlanHash != hash2 || !bytes.Equal(download.Artifact, release.Artifact) {
			t.Fatal("download differed from the immutable original artifact")
		}
	}
	readArtifact(first, "tenant-b", "policy", created.WorkId, http.StatusForbidden)
	readArtifact(second, "tenant-control", "policy", created.WorkId, http.StatusForbidden)
	readArtifact(second, "tenant-a", "other-policy", created.WorkId, http.StatusServiceUnavailable)
	readArtifact(second, "tenant-a", "policy", "work-"+strings.Repeat("0", 64), http.StatusServiceUnavailable)
	readWork(first, "tenant-b", created.WorkId, http.StatusForbidden)
	t.Log("a lost successful response replayed through the other replica with one revision and verifiable immutable Work")

	type raceResult struct {
		code int
		body []byte
		err  error
	}
	responses := make(chan raceResult, 2)
	start := make(chan struct{})
	for i, client := range []*http.Client{first, second} {
		candidate := strings.Replace(base, `"rules":[]`, fmt.Sprintf(`"rules":[{"id":"rule-%d","order":1,"match":{},"action":{"kind":"block"}}]`, i), 1)
		hash := preview(client, "tenant-a", "1", candidate, http.StatusOK)
		payload := submission("1", fmt.Sprintf("release-race-%d", i), candidate, hash)
		go func() {
			<-start
			code, body, err := serveTestExchange(ctx, client, http.MethodPost, submitPath, payload, true)
			responses <- raceResult{code: code, body: body, err: err}
		}()
	}
	close(start)
	var winner v1.SubmitIntentResponse
	seen := map[int]int{}
	for range 2 {
		response := <-responses
		if response.err != nil {
			t.Fatal(response.err)
		}
		seen[response.code]++
		if response.code == http.StatusOK && protojson.Unmarshal(response.body, &winner) != nil {
			t.Fatal("invalid CAS winner")
		}
	}
	if seen[http.StatusOK] != 1 || seen[http.StatusConflict] != 1 || winner.Revision != 2 {
		t.Fatalf("racing releases did not create exactly one next revision: %v", seen)
	}
	if err := replica.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replica.done:
	case <-ctx.Done():
		t.Fatal("terminated replica did not exit")
	}
	startServeTestReplica(t, ctx, dir, config, "127.0.0.1:8443")
	if readWork(first, "tenant-a", winner.WorkId, http.StatusOK).Revision != 2 ||
		submit(first, createRequest, http.StatusOK).WorkId != created.WorkId {
		t.Fatal("restart lost release work or historical idempotency")
	}
	if code, data := serveTestRequest(t, ctx, first, http.MethodGet, readPath, nil, false); code != http.StatusOK ||
		!bytes.Contains(data, []byte(`"revision":"2"`)) {
		t.Fatal("authoritative version not retained through restart")
	}
	t.Log("competing real publications created one new version; a fresh serve process read both durable generations")
	assertServeWorkPages(t, ctx, config.ETCD.Root, store, first, second, created.WorkId, winner.WorkId)
	prior := readArtifact(first, "tenant-a", "policy", created.WorkId, http.StatusOK)
	latest := readArtifact(second, "tenant-a", "policy", winner.WorkId, http.StatusOK)
	if prior.Revision != 1 || latest.Revision != 2 || prior.PlanHash == latest.PlanHash ||
		!bytes.Equal(prior.Artifact, release.Artifact) || bytes.Equal(prior.Artifact, latest.Artifact) {
		t.Fatal("new publication or process restart changed the historical download")
	}

	next := preview(first, "tenant-a", "2", base, http.StatusOK)
	tenant := base64.RawURLEncoding.EncodeToString([]byte("tenant-a"))
	resource := base64.RawURLEncoding.EncodeToString([]byte("policy"))
	inputKey := config.ETCD.Root + "/tenants/" + tenant + "/resources/" + resource + "/current-compilation-inputs"
	if _, err := store.Delete(ctx, inputKey); err != nil {
		t.Fatal(err)
	}
	preview(second, "tenant-a", "2", base, http.StatusServiceUnavailable)
	submit(first, submission("2", "unknown-inputs", base, next), http.StatusServiceUnavailable)
	submit(first, submission("2", "unknown-inputs-without-plan", base, ""), http.StatusServiceUnavailable)
	if _, err := store.Delete(ctx, inputKey+"/", clientv3.WithPrefix()); err != nil {
		t.Fatal(err)
	}
	submit(second, submission("2", "missing-all-inputs", base, ""), http.StatusServiceUnavailable)
	t.Log("deleting the current pointer or all input history did not downgrade the published resource to intent-only submission")

	root := config.ETCD.Root + "/tenants/" + tenant + "/work/"
	releaseKey := root + base64.RawURLEncoding.EncodeToString([]byte(winner.WorkId)) + "-release"
	edited := strings.Replace(string(artifact.Kvs[0].Value), base64.StdEncoding.EncodeToString(release.Artifact), base64.StdEncoding.EncodeToString([]byte("modified")), 1)
	if edited == string(artifact.Kvs[0].Value) {
		t.Fatal("could not change the frozen artifact bytes")
	}
	if _, err := store.Put(ctx, artifactKey, edited); err != nil {
		t.Fatal(err)
	}
	readArtifact(first, "tenant-a", "policy", created.WorkId, http.StatusServiceUnavailable)
	if _, err := store.Delete(ctx, releaseKey); err != nil {
		t.Fatal(err)
	}
	readArtifact(second, "tenant-a", "policy", winner.WorkId, http.StatusServiceUnavailable)
	readWork(second, "tenant-a", winner.WorkId, http.StatusServiceUnavailable)
	submit(second, createRequest, http.StatusServiceUnavailable)
	t.Log("deletion of the immutable release caused Work and replay verification to report unknown")
	t.Log("both official HTTPS replicas returned exact historical bytes to their authorized tenant and resource; denied, unknown, rewritten and deleted references returned no artifact")
}

func assertOfflineRelease(t *testing.T, ctx context.Context, args []string, artifact []byte) {
	t.Helper()
	for i := 0; i < 5; i++ {
		frozen, err := exec.CommandContext(ctx, "/tmp/switchyard", args...).Output()
		if err != nil || !bytes.Equal(bytes.TrimSpace(frozen), artifact) {
			t.Fatalf("independent compile process %d did not reproduce the exact release: %v", i, err)
		}
	}
	t.Log("five independent offline compilation processes reproduced the exact durable release JSON and PlanHash")
}

func assertCompileDiagnostic(t *testing.T, raw []byte, code, field, node string) {
	t.Helper()
	var result struct {
		Reason   string
		Metadata map[string]string
	}
	if err := json.Unmarshal(raw, &result); err != nil || result.Reason != "PLAN_REJECTED" ||
		result.Metadata["compileCode"] != code || result.Metadata["compileField"] != field ||
		result.Metadata["compileNodeId"] != node || bytes.Contains(raw, []byte("route lowering is unavailable")) {
		t.Fatalf("unexpected public compile diagnostic: %s", raw)
	}
}
