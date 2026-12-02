package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/rulesource"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/dnsrulesource"
	"switchyard/internal/service/inventory"
)

type dnsRuleSourceBrowserIdentity struct{ actor string }

func (i dnsRuleSourceBrowserIdentity) Authenticate(context.Context) (inventory.Principal, error) {
	return inventory.Principal{ID: i.actor}, nil
}

func TestDNSRuleSourceHTTPPublicationUsesIndependentEtcdGenerations(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	scope := domain.DNSRuleSourceScope{TenantID: f.scope.TenantID, LibraryID: "dns-browser-library"}
	const editor, readOnly = "source-editor", "source-reader"
	publishDNSRuleSourceGrants(t, f, scope, 1, editor, readOnly, true)
	access, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	var fetcher *rulesource.HTTPSFetcher
	sourceURL, sourceDigest := os.Getenv("SWITCHYARD_TEST_DNS_SOURCE_URL"), os.Getenv("SWITCHYARD_TEST_DNS_SOURCE_SHA256")
	if sourceURL != "" {
		u, err := url.Parse(sourceURL)
		if err != nil || !compiler.ValidDNSRuleSourceToken(sourceDigest) {
			t.Fatal("the optional HTTPS fixture requires its exact SHA-256")
		}
		fetcher, err = rulesource.NewHTTPSFetcher([]string{u.Hostname()}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	makeBrowser := func(actor string) (*httptest.Server, *http.Client) {
		t.Helper()
		browser := httptest.NewUnstartedServer(nil)
		service, err := dnsrulesource.New(dnsRuleSourceBrowserIdentity{actor}, access, f.store, fetcher, nil)
		if err != nil {
			t.Fatal(err)
		}
		browser.Config.Handler, err = dnsrulesource.NewHTTPHandler("https://"+browser.Listener.Addr().String(), service)
		if err != nil {
			t.Fatal(err)
		}
		browser.StartTLS()
		t.Cleanup(browser.Close)
		return browser, browser.Client()
	}
	server, client := makeBrowser(editor)
	reader, readerClient := makeBrowser(readOnly)
	call := func(server *httptest.Server, client *http.Client, path string, in, out proto.Message, status int) {
		t.Helper()
		method := http.MethodGet
		var body io.Reader
		if in != nil {
			method = http.MethodPost
			encoded, err := protojson.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			body = bytes.NewReader(encoded)
		}
		request, err := http.NewRequestWithContext(f.ctx, method, server.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", server.URL)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != status || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected HTTP response %s %s: %d, %s, %v", method, path, response.StatusCode, raw, err)
		}
		if out != nil && protojson.Unmarshal(raw, out) != nil {
			t.Fatalf("invalid HTTP response body: %s", raw)
		}
	}
	catalog := dnsrulesource.CatalogPath + "?" + url.Values{"tenantId": {scope.TenantID}, "libraryId": {scope.LibraryID}}.Encode()
	upload := func(base uint64, version, raw string) *v1.PreviewDnsRuleSourceRequest {
		return &v1.PreviewDnsRuleSourceRequest{TenantId: scope.TenantID, LibraryId: scope.LibraryID, ExpectedGeneration: &base,
			SourceId: "domain-feed", Format: compiler.DNSDomainListFormat, UpstreamVersion: version,
			Input: &v1.PreviewDnsRuleSourceRequest_Upload{Upload: []byte(raw)}}
	}
	save := func(base uint64, token string) *v1.SaveDnsRuleSourceRequest {
		return &v1.SaveDnsRuleSourceRequest{TenantId: scope.TenantID, LibraryId: scope.LibraryID, ExpectedGeneration: &base, PreviewToken: token}
	}
	const firstRaw = "suffix:Example.org\n!exact:private.example.org\n"
	var initial, first, second, historical, replay v1.DnsRuleSourceSnapshot
	var preview, preview2 v1.DnsRuleSourcePreview
	call(reader, readerClient, catalog, nil, &initial, 200)
	if initial.Generation != 0 || len(initial.Sources) != 0 || initial.HttpsImportAvailable != (fetcher != nil) {
		t.Fatalf("unexpected initial generation: %s", &initial)
	}
	call(reader, readerClient, dnsrulesource.PreviewPath, upload(0, "v1", firstRaw), nil, 403)
	call(server, client, dnsrulesource.PreviewPath, upload(0, "v1", firstRaw), &preview, 200)
	if preview.Before != nil || preview.Added != 2 || preview.Removed != 0 || preview.After.Sha256 != digestBytes([]byte(firstRaw)) ||
		len(preview.AddedExamples) != 2 || preview.AddedExamples[0].Name != "example.org" || !preview.AddedExamples[1].Excluded {
		t.Fatalf("unexpected normalized preview: %s", &preview)
	}
	call(reader, readerClient, catalog, nil, &initial, 200)
	if initial.Generation != 0 {
		t.Fatal("preview published the source")
	}
	call(reader, readerClient, dnsrulesource.SavePath, save(0, preview.PreviewToken), nil, 403)
	call(server, client, dnsrulesource.SavePath, save(0, preview.PreviewToken), &first, 200)
	call(server, client, dnsrulesource.PreviewPath, upload(0, "v2", "new.example.org\n"), nil, 409)
	secondSource := upload(1, "v2", "new.example.org\n")
	if fetcher != nil {
		secondSource.Input = &v1.PreviewDnsRuleSourceRequest_Url{Url: sourceURL}
		secondSource.ExpectedSha256 = &sourceDigest
	}
	call(server, client, dnsrulesource.PreviewPath, secondSource, &preview2, 200)
	if fetcher != nil && (preview2.After.GetSha256() != sourceDigest || preview2.After.GetHttpsHost() == "") {
		t.Fatalf("HTTPS preview did not retain the exact source: %s", &preview2)
	}
	if preview2.Before.GetUpstreamVersion() != "v1" || preview2.Added == 0 || preview2.Removed != 2 {
		t.Fatalf("unexpected second diff: %s", &preview2)
	}
	call(server, client, dnsrulesource.SavePath, save(1, preview2.PreviewToken), &second, 200)
	call(reader, readerClient, catalog+"&generation=1", nil, &historical, 200)
	call(server, client, dnsrulesource.SavePath, save(0, preview.PreviewToken), &replay, 200)
	if first.Generation != 1 || second.Generation != 2 || first.Sources[0].UpstreamVersion != "v1" || second.Sources[0].UpstreamVersion != "v2" ||
		!proto.Equal(&first, &historical) || !proto.Equal(&first, &replay) {
		t.Fatalf("source revisions or exact retry differ: %s %s %s %s", &first, &second, &historical, &replay)
	}
	var pending v1.DnsRuleSourcePreview
	call(server, client, dnsrulesource.PreviewPath, upload(2, "revoked", firstRaw), &pending, 200)
	publishDNSRuleSourceGrants(t, f, scope, 2, editor, readOnly, false)
	call(server, client, dnsrulesource.SavePath, save(2, pending.PreviewToken), nil, 403)
	publishDNSRuleSourceGrants(t, f, scope, 3, editor, readOnly, true)
	call(server, client, dnsrulesource.SavePath, save(2, pending.PreviewToken), nil, 409)
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.ResourceID()}, 0, "")
	if result, err := f.primary.Get(f.ctx, keys.current); err != nil || result.Count != 0 {
		t.Fatalf("saving a DNS source applied an object-library intent: %v", err)
	}
}

func publishDNSRuleSourceGrants(t *testing.T, f inventoryAuthorityFixture, scope domain.DNSRuleSourceScope, generation uint64, editor, reader string, allowCommit bool) {
	t.Helper()
	resource := scope.ResourceID()
	commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: scope.TenantID, Version: "dns-test", Complete: true, Grants: []commitpolicy.Grant{}}
	if allowCommit {
		commit.Grants = append(commit.Grants, commitpolicy.Grant{Actor: editor, Resource: resource, Operation: controller.CommitIntentOperation})
	}
	read := policy.Snapshot{Tenant: scope.TenantID, Version: commit.Version, Complete: true, Grants: []policy.Grant{
		{Actor: editor, Resource: resource, Operation: controller.IntentReadOperation},
		{Actor: reader, Resource: resource, Operation: controller.IntentReadOperation},
	}}
	descriptor, err := authorizer.DescribeSnapshot(generation, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	fence := domain.AuthFence{TenantID: scope.TenantID, AuthorityEpoch: f.head.Epoch, Generation: generation, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: scope.TenantID}, 0, "")
	prefix := f.root + "/tenants/" + component(scope.TenantID) + "/auth/snapshots/"
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(keys.epoch, f.head.Epoch),
		clientv3.OpPut(prefix+"commit-intent", encode(commit)), clientv3.OpPut(prefix+"inventory-read", encode(read))).Commit(); err != nil {
		t.Fatal(err)
	}
}
