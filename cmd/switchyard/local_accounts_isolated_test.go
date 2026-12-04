//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/admininit"
	"switchyard/internal/auth/oryauth"
)

const localAccountsServeMode = "serve-local-accounts"

func configureServeTestAccountAdmin(t *testing.T, ctx context.Context, dir string, config *serveConfig) {
	t.Helper()
	native, administration := serveTestRecoveryProvider(t, ctx, dir)
	if administration == isolatedBootstrapSocket || admininit.VerifySealedSocket(isolatedBootstrapSocket) != nil {
		t.Fatal("account administration did not leave the original bootstrap socket sealed")
	}
	var key [32]byte
	rand.Read(key[:])
	defer clear(key[:])
	keyFile := filepath.Join(dir, "account-operation.key")
	writeServeTestFile(t, keyFile, key[:])
	config.Ory.Whoami = "https://" + native
	config.Ory.AccountAdminSocket = administration
	config.Ory.AccountOperationKeyFile = keyFile
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(config.Ory.CAPEM)) {
		t.Fatal("invalid account provider trust anchor")
	}
	verify := etcd.InitialIntentPeerVerifier(etcd.WriterHead{IntentServerKeys: []string{serveTestProviderDigest(t)}})
	waitServeTest(t, ctx, nil, func() bool {
		info, err := os.Lstat(administration)
		return err == nil && info.Mode()&os.ModeSocket != 0 && oryauth.CheckProductionPeer(ctx, config.Ory.Whoami, roots, verify) == nil
	})
}

func serveTestBrowserAccounts(t *testing.T, ctx context.Context, pem []byte, owner, peer *http.Client, firstAddress, secondAddress, nativeAddress string,
	relay *serveTestRelay, grantTenantRead func(string),
) {
	t.Helper()
	const accounts, directory = "/v1/local-accounts", "/v1/console/tenants"
	if status, _ := serveTestRequest(t, ctx, owner, http.MethodGet, "/self-service/recovery/browser", nil, false); status != http.StatusNotFound {
		t.Fatalf("private recovery was exposed through the browser origin: %d", status)
	}
	list := func(client *http.Client) []*v1.LocalAccount {
		t.Helper()
		status, body := serveTestRequest(t, ctx, client, http.MethodGet, accounts, nil, false)
		var reply v1.ListLocalAccountsResponse
		if status != http.StatusOK || protojson.Unmarshal(body, &reply) != nil || !reply.CredentialOperationsAvailable {
			t.Fatalf("account admin was unavailable with a private native provider: HTTP %d", status)
		}
		return reply.Accounts
	}
	rows := list(owner)
	if len(rows) != 1 || !rows[0].InstallationOwner || rows[0].Username != "local-admin" {
		t.Fatal("unexpected initial installation owner")
	}
	newPassword := func() []byte {
		var secret [30]byte
		rand.Read(secret[:])
		defer clear(secret[:])
		result := make([]byte, base64.RawURLEncoding.EncodedLen(len(secret)))
		base64.RawURLEncoding.Encode(result, secret[:])
		return result
	}
	before, after := newPassword(), newPassword()
	defer clear(before)
	defer clear(after)
	const username = "account-reviewer"
	mutate := func(client *http.Client, path string, fields map[string]any, expected int, sameOrigin bool) *v1.LocalAccount {
		t.Helper()
		body, _ := json.Marshal(fields)
		defer clear(body)
		status, raw := serveTestRequest(t, ctx, client, http.MethodPost, accounts+path, body, sameOrigin)
		if status != expected {
			var problem struct{ Reason string }
			_ = json.Unmarshal(raw, &problem)
			t.Fatalf("account operation %s returned HTTP %d (%s), want %d", path, status, problem.Reason, expected)
		}
		if expected != http.StatusOK {
			return nil
		}
		var response v1.LocalAccountResponse
		if protojson.Unmarshal(raw, &response) != nil || response.Account == nil || response.Account.Username != username ||
			response.Account.ActorId == "" || response.Account.InstallationOwner || response.Account.CredentialVersion == 0 {
			t.Fatalf("invalid account result for %s", path)
		}
		return response.Account
	}
	login := func(secret []byte, expected int) (*http.Client, *http.Client) {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		first, second := serveTestClient(t, firstAddress, pem, jar), serveTestClient(t, secondAddress, pem, jar)
		action, csrf := serveTestLoginFlow(t, ctx, first)
		body, _ := json.Marshal(map[string]string{"method": "password", "identifier": username, "password": string(secret), "csrf_token": csrf})
		defer clear(body)
		status, _ := serveTestRequest(t, ctx, second, http.MethodPost, action, body, true)
		if status != expected {
			t.Fatalf("reviewer login returned HTTP %d, want %d", status, expected)
		}
		return first, second
	}
	assertAccess := func(client *http.Client, expected int) {
		t.Helper()
		status, raw := serveTestRequest(t, ctx, client, http.MethodGet, directory, nil, false)
		if status != expected {
			t.Fatalf("reviewer session returned HTTP %d, want %d", status, expected)
		}
		if expected == http.StatusOK {
			var result v1.ListConsoleTenantsResponse
			if protojson.Unmarshal(raw, &result) != nil || len(result.Tenants) != 0 {
				t.Fatal("new account inherited tenant grants")
			}
		}
	}
	create := map[string]any{"username": username, "operationId": uuid.NewString(), "password": string(before)}
	mutate(owner, ":create", create, http.StatusForbidden, false)
	account := mutate(peer, ":create", create, http.StatusOK, true)
	replay := mutate(owner, ":create", create, http.StatusOK, true)
	delete(create, "password")
	if replay.ActorId != account.ActorId || account.State != "active" || len(list(peer)) != 2 {
		t.Fatal("initial creation or exact replay changed the account identity")
	}
	reviewer, reviewerPeer := login(before, http.StatusOK)
	assertAccess(reviewer, http.StatusOK)
	if status, _ := serveTestRequest(t, ctx, reviewer, http.MethodGet, accounts, nil, false); status != http.StatusForbidden {
		t.Fatalf("non-admin reviewer could read global accounts: HTTP %d", status)
	}
	enabled := func(client *http.Client, expectedVersion uint64, next bool) *v1.LocalAccount {
		t.Helper()
		return mutate(client, ":setEnabled", map[string]any{"username": username, "operationId": uuid.NewString(), "enabled": next,
			"expectedCredentialVersion": strconv.FormatUint(expectedVersion, 10)}, http.StatusOK, true)
	}
	disabled := enabled(owner, account.CredentialVersion, false)
	if disabled.State != "disabled" || disabled.CredentialVersion <= account.CredentialVersion {
		t.Fatal("disable did not advance the account state")
	}
	assertAccess(reviewer, http.StatusUnauthorized)
	assertAccess(reviewerPeer, http.StatusUnauthorized)
	login(before, http.StatusBadRequest)
	restored := enabled(peer, disabled.CredentialVersion, true)
	if restored.State != "active" || restored.CredentialVersion <= disabled.CredentialVersion {
		t.Fatal("enable did not advance the account state")
	}
	assertAccess(reviewerPeer, http.StatusUnauthorized)
	reviewer, reviewerPeer = login(before, http.StatusOK)
	assertAccess(reviewer, http.StatusOK)
	native := serveTestClient(t, nativeAddress, pem, nil)
	native.Jar = reviewer.Jar
	if status, _ := serveTestRequest(t, ctx, native, http.MethodGet, "/sessions/whoami", nil, false); status != http.StatusOK {
		t.Fatalf("the provider did not recognize the reviewer session before reset: HTTP %d", status)
	}
	t.Log("created, disabled and re-enabled the unprivileged account across both same-origin replicas")
	grantTenantRead(account.ActorId)
	assertTenantRead := func(clients ...*http.Client) {
		t.Helper()
		for _, client := range clients {
			status, body := serveTestRequest(t, ctx, client, http.MethodGet, directory, nil, false)
			var result v1.ListConsoleTenantsResponse
			if status != http.StatusOK || protojson.Unmarshal(body, &result) != nil || len(result.Tenants) != 1 || result.Tenants[0].TenantId != "tenant-a" {
				t.Fatalf("an admitted reviewer could not read the assigned tenant: HTTP %d", status)
			}
		}
	}
	assertTenantRead(reviewer, reviewerPeer)
	reset := map[string]any{"username": username, "operationId": uuid.NewString(), "password": string(after)}
	finished := mutate(owner, ":resetPassword", reset, http.StatusOK, true)
	resetReplay := mutate(peer, ":resetPassword", reset, http.StatusOK, true)
	delete(reset, "password")
	if finished.State != "active" || finished.ActorId != account.ActorId || finished.CredentialVersion <= restored.CredentialVersion ||
		resetReplay.CredentialVersion != finished.CredentialVersion {
		t.Fatal("password reset did not keep the same account or replayed a second change")
	}
	if status, _ := serveTestRequest(t, ctx, native, http.MethodGet, "/sessions/whoami", nil, false); status != http.StatusUnauthorized {
		t.Fatalf("the old session was not revoked at the native provider: HTTP %d", status)
	}
	for _, revokedBrowser := range []*http.Client{reviewer, reviewerPeer} {
		serveTestDeniedSessionRead(t, ctx, revokedBrowser, directory, http.StatusUnauthorized, "UNAUTHENTICATED")
	}
	login(before, http.StatusBadRequest)
	renewed, renewedPeer := login(after, http.StatusOK)
	assertTenantRead(renewed, renewedPeer)
	func() {
		relay.setBlocked(true)
		defer relay.setBlocked(false)
		for _, client := range []*http.Client{reviewer, reviewerPeer, renewed, renewedPeer} {
			serveTestDeniedSessionRead(t, ctx, client, directory, http.StatusServiceUnavailable, "DIRECTORY_UNAVAILABLE")
		}
	}()
	assertTenantRead(renewed, renewedPeer)
	t.Log("both replicas returned 401 without tenant data for the administrator-reset Cookie, 200 with the assigned tenant for the fresh Cookie, and 503 without data for both during the provider fault")
}
