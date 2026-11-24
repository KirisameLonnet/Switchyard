package oryauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	ory "github.com/ory/kratos-client-go/v26"
)

var ErrNativeReset = errors.New("native credential recovery is unavailable or unconfirmed")
var ErrNativeResetCode = errors.New("native credential recovery code is rejected or expired")
var ErrNativeResetPassword = errors.New("native password policy rejected the replacement")

// NativePasswordRecovery uses two fixed paths: an owner-only Kratos socket
// that issues and revokes credentials, and the pinned public identity peer.
type NativePasswordRecovery struct {
	admin, public *http.Client
	upstream      string
	browserHost   string
}

type NativeRecoveryCode struct {
	Flow      string
	Identity  string
	Secret    string
	ExpiresAt time.Time
}

// NativeResetSession contains a bearer credential. Callers must keep it
// inside the private credential operation and omit it from diagnostics.
type NativeResetSession struct {
	Identity  string
	Flow      string
	SessionID string
	Token     string
	ExpiresAt time.Time
}

func NewNativePasswordRecovery(adminSocket, endpoint, browserOrigin string, roots *x509.CertPool,
	verify func(tls.ConnectionState) error) (*NativePasswordRecovery, error) {
	peer, err := loopbackEndpoint(endpoint)
	browser, browserErr := url.Parse(browserOrigin)
	if err != nil || browserErr != nil || !validNativeRecoverySocket(adminSocket) || roots == nil || verify == nil ||
		browser.Scheme != "https" || browser.Host == "" || browser.User != nil || browser.RawQuery != "" ||
		browser.Fragment != "" || browser.Path != "" {
		return nil, ErrNativeReset
	}
	dialer := &net.Dialer{Timeout: timeout}
	dontRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &NativePasswordRecovery{upstream: "https://" + peer.Host, browserHost: browser.Host,
		admin: &http.Client{Timeout: timeout, CheckRedirect: dontRedirect, Transport: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				if !validNativeRecoverySocket(adminSocket) {
					return nil, ErrNativeReset
				}
				return dialer.DialContext(ctx, "unix", adminSocket)
			},
		}},
		public: &http.Client{Timeout: 2 * timeout, CheckRedirect: dontRedirect, Transport: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, DialContext: dialer.DialContext,
			MaxResponseHeaderBytes: 32 << 10, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: 2 * timeout,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone(), VerifyConnection: verify},
		}}}, nil
}

func validNativeRecoverySocket(path string) bool {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return false
	}
	dir := filepath.Dir(path)
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil || canonical != dir {
		return false
	}
	parent, err := os.Stat(dir)
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return false
	}
	node, err := os.Lstat(path)
	return err == nil && node.Mode().Type() == os.ModeSocket && node.Mode().Perm() == 0600
}

func (r *NativePasswordRecovery) IssueCode(ctx context.Context, identity string, lifespan time.Duration) (NativeRecoveryCode, error) {
	empty := NativeRecoveryCode{}
	if !canonicalUUID(identity) || lifespan <= 0 || lifespan > 10*time.Minute {
		return empty, ErrNativeReset
	}
	input := ory.NewCreateRecoveryCodeForIdentityBody(identity)
	input.SetExpiresIn(lifespan.String())
	input.SetFlowType("api")
	var reply ory.RecoveryCodeForIdentity
	status, err := resetRequest(ctx, r.admin, http.MethodPost, "http://kratos-reset/admin/recovery/code", "", input, &reply)
	if err != nil || (status != http.StatusOK && status != http.StatusCreated) || reply.ExpiresAt == nil || !validResetCode(reply.RecoveryCode) {
		return empty, ErrNativeReset
	}
	link, err := url.Parse(reply.RecoveryLink)
	if err != nil || link.Scheme != "https" || link.Host != r.browserHost || link.User != nil || link.Fragment != "" {
		return empty, ErrNativeReset
	}
	flowID := link.Query().Get("flow")
	if !canonicalUUID(flowID) {
		return empty, ErrNativeReset
	}
	return NativeRecoveryCode{Flow: flowID, Identity: identity, Secret: reply.RecoveryCode, ExpiresAt: *reply.ExpiresAt}, nil
}

func (r *NativePasswordRecovery) ConsumeCode(ctx context.Context, code NativeRecoveryCode) (NativeResetSession, error) {
	empty := NativeResetSession{}
	if !canonicalUUID(code.Flow) || !canonicalUUID(code.Identity) || !validResetCode(code.Secret) || code.ExpiresAt.IsZero() {
		return empty, ErrNativeResetCode
	}
	var reply struct {
		ID, State    string
		ContinueWith []struct {
			Action string `json:"action"`
			Token  string `json:"ory_session_token"`
			Flow   struct {
				ID string `json:"id"`
			} `json:"flow"`
		} `json:"continue_with"`
	}
	status, err := resetRequest(ctx, r.public, http.MethodPost, r.upstream+"/self-service/recovery?flow="+code.Flow, "",
		map[string]string{"method": "code", "code": code.Secret}, &reply)
	if status >= 300 && status < 500 {
		return empty, ErrNativeResetCode
	}
	if err != nil {
		return empty, fmt.Errorf("%w: recovery challenge response status %d", ErrNativeReset, status)
	}
	if status != http.StatusOK || reply.ID != code.Flow || reply.State != "passed_challenge" {
		return empty, ErrNativeResetCode
	}
	var settings, token string
	for _, action := range reply.ContinueWith {
		switch action.Action {
		case "show_settings_ui":
			if settings != "" || !canonicalUUID(action.Flow.ID) {
				return empty, ErrNativeReset
			}
			settings = action.Flow.ID
		case "set_ory_session_token":
			if token != "" || !validResetToken(action.Token) {
				return empty, ErrNativeReset
			}
			token = action.Token
		default:
			return empty, ErrNativeReset
		}
	}
	if settings == "" || token == "" {
		return empty, ErrNativeReset
	}
	var session ory.Session
	status, err = resetRequest(ctx, r.public, http.MethodGet, r.upstream+"/sessions/whoami", token, nil, &session)
	ref, sessionErr := checkedSession(&session, true)
	if err != nil || status != http.StatusOK || sessionErr != nil || ref.IdentityID != code.Identity {
		return empty, ErrNativeReset
	}
	return NativeResetSession{Identity: ref.IdentityID, Flow: settings, SessionID: ref.ID, Token: token, ExpiresAt: ref.ExpiresAt}, nil
}

func (r *NativePasswordRecovery) ChangePassword(ctx context.Context, session NativeResetSession, password []byte) error {
	if len(password) < 12 || len(password) > 72 {
		return ErrNativeReset
	}
	applied, err := r.settings(ctx, session, http.MethodPost, map[string]string{"method": "password", "password": string(password)})
	if err != nil {
		return err
	}
	if !applied {
		return ErrNativeReset
	}
	return nil
}

func (r *NativePasswordRecovery) ConfirmPassword(ctx context.Context, session NativeResetSession) (bool, error) {
	return r.settings(ctx, session, http.MethodGet, nil)
}

// ConfirmSessionRevoked checks the exact recovery session at the pinned
// public endpoint. Revoking on a different native store cannot reopen the
// product account while the recovery session is still valid here.
func (r *NativePasswordRecovery) ConfirmSessionRevoked(ctx context.Context, session NativeResetSession) error {
	if !canonicalUUID(session.Identity) || !canonicalUUID(session.SessionID) || !validResetToken(session.Token) || !time.Now().Before(session.ExpiresAt) {
		return ErrNativeReset
	}
	status, err := resetRequest(ctx, r.public, http.MethodGet, r.upstream+"/sessions/whoami", session.Token, nil, nil)
	if err != nil || status != http.StatusUnauthorized {
		return ErrNativeReset
	}
	return nil
}

func (r *NativePasswordRecovery) settings(ctx context.Context, session NativeResetSession, method string, body any) (bool, error) {
	if !canonicalUUID(session.Flow) || !canonicalUUID(session.Identity) || !canonicalUUID(session.SessionID) ||
		!validResetToken(session.Token) || !time.Now().Before(session.ExpiresAt) {
		return false, ErrNativeReset
	}
	var whoami ory.Session
	status, err := resetRequest(ctx, r.public, http.MethodGet, r.upstream+"/sessions/whoami", session.Token, nil, &whoami)
	ref, sessionErr := checkedSession(&whoami, true)
	if err != nil || status != http.StatusOK || sessionErr != nil || ref.ID != session.SessionID || ref.IdentityID != session.Identity {
		return false, ErrNativeReset
	}
	path := "/self-service/settings/flows?id=" + session.Flow
	if method == http.MethodPost {
		path = "/self-service/settings?flow=" + session.Flow
	}
	var state settingsFlow
	status, err = resetRequest(ctx, r.public, method, r.upstream+path, session.Token, body, &state)
	if err != nil || state.ID != session.Flow || state.Type != "api" || state.Identity.ID != session.Identity {
		return false, ErrNativeReset
	}
	if method == http.MethodPost && status == http.StatusBadRequest && state.passwordRejected() {
		return false, ErrNativeResetPassword
	}
	if status != http.StatusOK {
		return false, ErrNativeReset
	}
	switch state.State {
	case "success":
		return true, nil
	case "show_form":
		return false, nil
	default:
		return false, ErrNativeReset
	}
}

func (r *NativePasswordRecovery) RevokeIdentitySessions(ctx context.Context, identity string) error {
	if !canonicalUUID(identity) {
		return ErrNativeReset
	}
	endpoint := "http://kratos-reset/admin/identities/" + identity + "/sessions"
	status, err := resetRequest(ctx, r.admin, http.MethodDelete, endpoint, "", nil, nil)
	if err == nil && status == http.StatusNoContent {
		return nil
	}
	// Kratos can return 404 after all sessions are already gone. Reconcile
	// an empty active list only for an identity still known to the provider.
	if err == nil && status == http.StatusNotFound {
		if _, err := r.Account(ctx, identity); err != nil {
			return err
		}
		var active []json.RawMessage
		status, err := resetRequest(ctx, r.admin, http.MethodGet, endpoint+"?active=true&page_size=1", "", nil, &active)
		if err == nil && status == http.StatusOK && active != nil && len(active) == 0 {
			return nil
		}
	}
	return fmt.Errorf("%w: native session revocation response status %d", ErrNativeReset, status)
}

func (r *NativePasswordRecovery) Account(ctx context.Context, identity string) (string, error) {
	if !canonicalUUID(identity) {
		return "", ErrNativeReset
	}
	var reply ory.Identity
	status, err := resetRequest(ctx, r.admin, http.MethodGet, "http://kratos-reset/admin/identities/"+identity, "", nil, &reply)
	traits, _ := reply.Traits.(map[string]any)
	account, _ := traits["username"].(string)
	if err != nil || status != http.StatusOK || reply.Id != identity || reply.State == nil || *reply.State != "active" || !validAccount(account) {
		return "", ErrNativeReset
	}
	return account, nil
}

func resetRequest(ctx context.Context, client *http.Client, method, endpoint, token string, body, result any) (int, error) {
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return 0, ErrNativeReset
		}
		defer clear(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data))
	if err != nil {
		return 0, ErrNativeReset
	}
	request.Header.Set("Accept", "application/json")
	if len(data) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("X-Session-Token", token)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, ErrNativeReset
	}
	defer response.Body.Close()
	const maxBody = 128 << 10
	content, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	defer clear(content)
	if err != nil || len(content) > maxBody || response.Header.Get("Location") != "" {
		return response.StatusCode, ErrNativeReset
	}
	_, settingsResponse := result.(*settingsFlow)
	if result == nil || (response.StatusCode < 200 || response.StatusCode >= 300) &&
		!(settingsResponse && method == http.MethodPost && response.StatusCode == http.StatusBadRequest) {
		return response.StatusCode, nil
	}
	contentType, _, typeErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if typeErr != nil || contentType != "application/json" || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || !strictJSON(content) || json.Unmarshal(content, result) != nil {
		return response.StatusCode, ErrNativeReset
	}
	return response.StatusCode, nil
}

func validResetCode(value string) bool {
	return len(value) >= 6 && len(value) <= 32 && strings.IndexFunc(value, func(char rune) bool {
		return (char < '0' || char > '9') && (char < 'A' || char > 'Z') && (char < 'a' || char > 'z')
	}) == -1
}

func validResetToken(value string) bool {
	return len(value) >= 32 && len(value) <= 4096 && strings.IndexFunc(value, func(char rune) bool {
		return char < 33 || char > 126
	}) == -1
}
