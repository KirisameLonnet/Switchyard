//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/admininit"
	"switchyard/internal/auth/oryauth"
)

func serveTestNativeReset(t *testing.T, ctx context.Context, dir string, pem []byte, identity string, password []byte, browser *http.Client) {
	t.Helper()
	native, socket := serveTestRecoveryProvider(t, ctx, dir)
	if admininit.VerifySealedSocket(isolatedBootstrapSocket) != nil {
		t.Fatal("bootstrap socket was reopened in the separate recovery fixture")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid isolated Kratos root")
	}
	verify := etcd.InitialIntentPeerVerifier(etcd.WriterHead{IntentServerKeys: []string{serveTestProviderDigest(t)}})
	recovery, err := oryauth.NewNativePasswordRecovery(socket, "https://"+native, serveTestOrigin, roots, verify)
	if err != nil {
		t.Fatal(err)
	}
	if account, err := recovery.Account(ctx, identity); err != nil || account != "local-admin" {
		t.Fatal("could not bind the exact stable native identity before issuing recovery")
	}
	if status, _ := serveTestRequest(t, ctx, browser, http.MethodGet, "/self-service/recovery/browser", nil, false); status != http.StatusNotFound {
		t.Fatalf("official serve exposed unreviewed public recovery: %d", status)
	}
	if _, err := recovery.IssueCode(ctx, uuid.NewString(), time.Minute); err == nil {
		t.Fatal("native issuer accepted an unknown target identity")
	}
	expiring, err := recovery.IssueCode(ctx, identity, time.Nanosecond)
	if err != nil {
		t.Fatalf("native short-lived code issuance failed: %v", err)
	}
	if _, err := recovery.ConsumeCode(ctx, expiring); !errors.Is(err, oryauth.ErrNativeResetCode) {
		t.Fatalf("the actual expired code was not refused: %v", err)
	}
	active, err := recovery.IssueCode(ctx, identity, time.Minute)
	if err != nil {
		t.Fatalf("native recovery code issuance failed: %v", err)
	}
	wrong := active
	if active.Secret[0] == '0' {
		wrong.Secret = "1" + active.Secret[1:]
	} else {
		wrong.Secret = "0" + active.Secret[1:]
	}
	if _, err := recovery.ConsumeCode(ctx, wrong); !errors.Is(err, oryauth.ErrNativeResetCode) {
		t.Fatalf("the actual incorrect code was not refused: %v", err)
	}
	credential, err := recovery.ConsumeCode(ctx, active)
	if err != nil {
		t.Fatalf("real native code could not be redeemed with no mail or recovery address: %v", err)
	}
	if _, err := recovery.ConsumeCode(ctx, active); !errors.Is(err, oryauth.ErrNativeResetCode) {
		t.Fatalf("one-time native recovery code was replayable: %v", err)
	}
	if applied, err := recovery.ConfirmPassword(ctx, credential); err != nil || applied {
		t.Fatalf("the actual untouched settings flow was not pending: %v", err)
	}
	confused := credential
	confused.Identity = uuid.NewString()
	if _, err := recovery.ConfirmPassword(ctx, confused); err == nil {
		t.Fatal("the adapter accepted a native session for a different identity")
	}
	secret := make([]byte, 30)
	rand.Read(secret)
	defer clear(secret)
	newPassword := []byte(base64.RawURLEncoding.EncodeToString(secret))
	defer clear(newPassword)
	if err := recovery.ChangePassword(ctx, credential, newPassword); err != nil {
		t.Fatalf("the actual native settings flow could not change the password: %v", err)
	}
	if applied, err := recovery.ConfirmPassword(ctx, credential); err != nil || !applied {
		t.Fatalf("provider success could not be checked independently: %v", err)
	}
	if err := recovery.RevokeIdentitySessions(ctx, identity); err != nil {
		t.Fatalf("actual native revocation failed: %v", err)
	}
	if err := recovery.RevokeIdentitySessions(ctx, identity); err != nil {
		t.Fatalf("actual native revocation was not idempotent: %v", err)
	}
	nativeBrowser := serveTestClient(t, native, pem, nil)
	nativeBrowser.Jar = browser.Jar
	if status, _ := serveTestRequest(t, ctx, nativeBrowser, http.MethodGet, "/sessions/whoami", nil, false); status != http.StatusUnauthorized {
		t.Fatalf("the original session remained usable at native Kratos: %d", status)
	}
	const read = "/v1/current-intent?tenantId=tenant-a&resourceId=policy"
	if status, _ := serveTestRequest(t, ctx, browser, http.MethodGet, read, nil, false); status != http.StatusUnauthorized && status != http.StatusServiceUnavailable {
		t.Fatalf("old native session was accepted after revocation: %d", status)
	}
	login := func(password []byte) int {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := serveTestClient(t, "127.0.0.1:8443", pem, jar)
		action, csrf := serveTestLoginFlow(t, ctx, client)
		body := []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin", "password": string(password), "csrf_token": csrf}))
		defer clear(body)
		status, _ := serveTestRequest(t, ctx, client, http.MethodPost, action, body, true)
		return status
	}
	if status := login(password); status != http.StatusBadRequest {
		t.Fatalf("formal password login did not reject the original credential: %d", status)
	}
	if status := login(newPassword); status != http.StatusOK {
		t.Fatalf("formal password login did not accept the actual new credential: %d", status)
	}
	t.Log("the real native recovery code worked with no email, rejected wrong, expired and repeated codes, changed the password and invalidated old sessions")
}

func serveTestRecoveryProvider(t *testing.T, ctx context.Context, dir string) (string, string) {
	t.Helper()
	tlsFiles := testProviderTLS{CA: "/tmp/cert.pem", Certificate: "/tmp/cert.pem", Key: "/tmp/key.pem"}
	native, socket, _ := startServeTestKratosVariant(t, ctx, dir, isolatedBootstrapDSN, tlsFiles, configureTestRecoveryProvider)
	return native, socket
}

func configureTestRecoveryProvider(config string) string {
	config = strings.NewReplacer("    code:\n      enabled: false", "    code:\n      enabled: true",
		"    recovery:\n      enabled: false", "    recovery:\n      enabled: true\n      use: code",
		"      lifespan: 4s", "      lifespan: 10m").Replace(config)
	return config + "\nfeature_flags:\n  use_continue_with_transitions: true\n"
}
