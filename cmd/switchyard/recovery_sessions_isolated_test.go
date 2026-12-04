//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/oryauth"
	"switchyard/internal/domain"
)

type testProviderTLS struct {
	CA, Certificate, Key string
}

func startServeTestKratosVariant(t *testing.T, ctx context.Context, dir, dsn string,
	providerTLS testProviderTLS, configure func(string) string) (string, string, []byte) {
	t.Helper()
	return startServeTestKratosOnPort(t, ctx, dir, dsn, 18443, providerTLS, configure)
}

func startServeTestKratosOnPort(t *testing.T, ctx context.Context, dir, dsn string, port int,
	providerTLS testProviderTLS, configure func(string) string) (native, socket string, ca []byte) {
	t.Helper()
	administration := filepath.Join(dir, "next-admin")
	if err := os.MkdirAll(administration, 0700); err != nil {
		t.Fatal(err)
	}
	portText := strconv.Itoa(port)
	native, socket = "127.0.0.1:"+portText, filepath.Join(administration, "admin.sock")
	raw, err := os.ReadFile("/tmp/kratos.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	nativeConfig := strings.NewReplacer("dsn: "+isolatedBootstrapDSN, "dsn: "+dsn,
		"  public:\n", "  public:\n    port: "+portText+"\n", isolatedBootstrapSocket, socket,
		"/tmp/cert.pem", providerTLS.Certificate, "/tmp/key.pem", providerTLS.Key).Replace(string(raw))
	if !strings.Contains(nativeConfig, "dsn: "+dsn) {
		t.Fatal("the native provider fixture did not select restored PostgreSQL")
	}
	if configure != nil {
		nativeConfig = configure(nativeConfig)
	}
	file := filepath.Join(dir, "next-kratos.yaml")
	writeServeTestFile(t, file, []byte(nativeConfig))
	provider := exec.CommandContext(ctx, "kratos", "serve", "--sqa-opt-out", "-c", file)
	provider.Stderr = os.Stderr
	if err := provider.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Process.Kill() })
	exited := make(chan error, 1)
	go func() { exited <- provider.Wait() }()
	waitServeTest(t, ctx, exited, func() bool {
		conn, err := net.DialTimeout("tcp", native, 200*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	pem, err := os.ReadFile(providerTLS.CA)
	if err != nil {
		t.Fatal(err)
	}
	return native, socket, pem
}

func serveTestIdentitySessionEpochs(t *testing.T, ctx context.Context, dir string, recovery recoveryReservationConfig,
	target *pgxpool.Pool, browser *http.Client, providerTLS testProviderTLS) {
	t.Helper()
	// Exercise the real restored provider and ledger while the product
	// activation gate is still closed. The cloned realm is disposable.
	native, _, pem := startServeTestKratosVariant(t, ctx, dir, recovery.KratosDSN, providerTLS, nil)
	originalPEM, err := os.ReadFile("/tmp/cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) || !roots.AppendCertsFromPEM(originalPEM) {
		t.Fatal("could not trust both old and new provider CA chains")
	}
	verify := etcd.InitialIntentPeerVerifier(etcd.WriterHead{IntentServerKeys: recovery.RestoredKratosKeys})
	if err := oryauth.CheckProductionPeer(ctx, "https://"+native, roots, verify); err != nil ||
		oryauth.CheckProductionPeer(ctx, "https://127.0.0.1:4433", roots, verify) == nil {
		t.Fatal("independent successor provider keys did not distinguish the real restored and original Kratos")
	}
	t.Log("the successor credential authenticated the actual restored Kratos and refused the still-trusted old provider")
	oldNative := serveTestClient(t, native, pem, nil)
	oldNative.Jar = browser.Jar
	sessionInfo := func(client *http.Client) oryauth.SessionRef {
		t.Helper()
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/sessions/whoami", nil, false)
		var session struct {
			ID        string    `json:"id"`
			Active    bool      `json:"active"`
			ExpiresAt time.Time `json:"expires_at"`
			Identity  struct {
				ID     string `json:"id"`
				Traits struct {
					Username string `json:"username"`
				} `json:"traits"`
			} `json:"identity"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &session) != nil || !session.Active || session.ID == "" ||
			session.Identity.ID == "" || session.Identity.Traits.Username != "local-admin" {
			t.Fatalf("actual restored provider did not recognize the session: HTTP %d", code)
		}
		return oryauth.SessionRef{ID: session.ID, IdentityID: session.Identity.ID, Account: session.Identity.Traits.Username, ExpiresAt: session.ExpiresAt}
	}
	newLedger := func(epoch string, generation uint64) *postgres.LocalSessions {
		t.Helper()
		scope := domain.IdentityAuthority{ID: recovery.Recovery.AuthorityID, Epoch: epoch, Generation: generation}
		ledger, err := postgres.NewLocalSessions(target, recovery.PrincipalBinding, scope)
		if err != nil {
			t.Fatal(err)
		}
		return ledger
	}
	hold := func(ledger *postgres.LocalSessions, session oryauth.SessionRef, accepted bool) {
		t.Helper()
		release, err := ledger.Hold(ctx, session)
		if release != nil {
			release()
		}
		if accepted && (err != nil || release == nil) || !accepted && !errors.Is(err, oryauth.ErrInactive) {
			t.Fatalf("unexpected acceptance of native session in ledger scope: accepted=%t, err=%v", accepted, err)
		}
	}
	original := sessionInfo(oldNative)
	legacy := newLedger(recovery.Recovery.Epoch, 1)
	successor := newLedger(recovery.NextEpoch, 2)
	hold(legacy, original, true)
	hold(successor, original, false)
	var archived []byte
	if err := target.QueryRow(ctx, `SELECT cookie_proof FROM switchyard_identity.local_session_admissions WHERE session_id = $1`, original.ID).
		Scan(&archived); err != nil || len(archived) != len(oryauth.CookieProof{}) {
		t.Fatal("restored PostgreSQL did not contain the original login proof")
	}
	oldProof := oryauth.CookieProof(archived)
	clear(archived)
	verifyProof := func(ledger *postgres.LocalSessions, proof oryauth.CookieProof, want bool) {
		t.Helper()
		if inactive, err := ledger.CookieInactive(ctx, proof); err != nil || inactive != want {
			t.Fatalf("retirement proof lookup returned %t (%v), want %t", inactive, err, want)
		}
	}
	verifyProof(legacy, oldProof, false)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	freshNative := serveTestClient(t, native, pem, jar)
	version, err := successor.LoginVersion(ctx, original.Account)
	if err != nil || version == 0 {
		t.Fatal("the restored identity cannot begin a legitimate login")
	}
	password, err := os.ReadFile("/tmp/password")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	action, csrf := serveTestLoginFlow(t, ctx, freshNative)
	credentials := []byte(testJSON(t, map[string]string{"method": "password", "identifier": original.Account,
		"password": string(password), "csrf_token": csrf}))
	defer clear(credentials)
	if code, _ := serveTestRequest(t, ctx, freshNative, http.MethodPost, action, credentials, true); code != http.StatusOK {
		t.Fatalf("fresh native login in the paired identity clone returned %d", code)
	}
	fresh := sessionInfo(freshNative)
	if fresh.ID == original.ID || fresh.IdentityID != original.IdentityID || successor.Register(ctx, fresh, version, oryauth.CookieProof{1}) != nil {
		t.Fatal("the real native login could not obtain a fresh successor admission")
	}
	hold(newLedger(recovery.NextEpoch, 2), fresh, true)
	hold(newLedger(recovery.NextEpoch, 3), fresh, false)
	hold(legacy, fresh, false)
	if err := successor.Revoke(ctx, original); err == nil {
		t.Fatal("the successor modified a retired generation admission")
	}
	hold(legacy, original, true)
	hold(successor, fresh, true)
	if err := successor.Revoke(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	hold(successor, fresh, false)
	verifyProof(successor, oryauth.CookieProof{1}, true)
	t.Log("restored native Kratos accepted the old cookie and a fresh password login; the actual product ledger admitted only the fresh successor registration")
	serveTestRetiredPasswordFlow(t, ctx, oldNative, original, legacy, successor)
	verifyProof(legacy, oldProof, true)
	verifyProof(successor, oldProof, false)
	verifyProof(newLedger(recovery.Recovery.Epoch, 2), oldProof, false)
	otherAuthority, err := postgres.NewLocalSessions(target, recovery.PrincipalBinding, domain.IdentityAuthority{
		ID: "unrelated-authority", Epoch: recovery.Recovery.Epoch, Generation: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyProof(otherAuthority, oldProof, false)
	if _, err := target.Exec(ctx, `UPDATE switchyard_identity.local_session_admissions SET expires_at = clock_timestamp()
		WHERE session_id = $1`, original.ID); err != nil {
		t.Fatal(err)
	}
	verifyProof(legacy, oldProof, false)
	t.Log("a restored Cookie proof confirmed retirement in its original scope only and became unusable at admission expiry")
}

func serveTestRetiredPasswordFlow(t *testing.T, ctx context.Context, native *http.Client, session oryauth.SessionRef,
	legacy, successor *postgres.LocalSessions) {
	t.Helper()
	action, csrf := serveTestFlow(t, ctx, native, "/self-service/settings")
	target, err := url.ParseRequestURI(action)
	if err != nil || target.Query().Get("flow") == "" {
		t.Fatal("actual Kratos settings action has no flow")
	}
	flow := target.Query().Get("flow")
	if err := legacy.BeginPasswordChange(ctx, session, flow); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 30)
	rand.Read(secret)
	defer clear(secret)
	change := []byte(testJSON(t, map[string]string{
		"method": "password", "password": base64.RawURLEncoding.EncodeToString(secret), "csrf_token": csrf,
	}))
	defer clear(change)
	code, reply := serveTestRequest(t, ctx, native, http.MethodPost, action, change, true)
	var result struct {
		State string `json:"state"`
	}
	if code != http.StatusOK || json.Unmarshal(reply, &result) != nil || result.State != "success" {
		t.Fatalf("the real restored provider did not apply the password change: HTTP %d", code)
	}
	if err := successor.FinishPasswordChange(ctx, session, flow, true); !errors.Is(err, oryauth.ErrInactive) {
		t.Fatalf("the successor resolved a real retired-scope password flow: %v", err)
	}
	if version, err := successor.LoginVersion(ctx, session.Account); err != nil || version != 0 {
		t.Fatalf("the unresolved old operation reopened admission: %v", err)
	}
	if err := legacy.FinishPasswordChange(ctx, session, flow, true); err != nil {
		t.Fatalf("the original scope no longer recognized its actual native success: %v", err)
	}
	t.Log("a real successful Kratos password flow remained pending in the successor and could only be resolved in its original admission scope")
}
