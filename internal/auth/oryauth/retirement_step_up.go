package oryauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/transport"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	"switchyard/internal/service/inventory"
)

const (
	retirementStepUpStartPath  = "/self-service/retirement-step-up/start"
	retirementStepUpFinishPath = "/self-service/retirement-step-up/finish"
	retirementStepUpCookie     = "__Host-switchyard-retirement-step-up"
	retirementStepUpLifetime   = 5 * time.Minute
)

var ErrRetirementStepUpRequired = errors.New("recent password verification is required for node retirement")

// RequireRetirementStepUp uses the locally admitted request's session. A new
// ordinary login, a copied proof for a different cookie, or another subject
// cannot supply the verification for this request.
func (a *Authenticator) RequireRetirementStepUp(ctx context.Context) error {
	guard, _ := ctx.Value(sessionRequestKey{}).(*sessionRequest)
	tr, ok := transport.FromServerContext(ctx)
	if !ok || guard == nil || guard.auth != a || guard.release == nil {
		return ErrRetirementStepUpRequired
	}
	request, ok := tr.(*khttp.Transport)
	if !ok || request == nil || request.Request() == nil {
		return ErrRetirementStepUpRequired
	}
	headers := request.Request().Header.Values("Cookie")
	cookie, found := extractCookie(headers, a.cookieName)
	proof, signed := extractCookie(headers, retirementStepUpCookie)
	if !found || !signed || !a.validRetirementProof("verified", "", guard.session, a.cookieProof(cookie), proof, time.Now()) {
		return ErrRetirementStepUpRequired
	}
	return nil
}

func (a *Authenticator) retirementProof(kind, flow string, session SessionRef, cookie CookieProof, deadline time.Time) string {
	var payload [8 + sha256.Size]byte
	binary.BigEndian.PutUint64(payload[:8], uint64(deadline.Unix()))
	mac := hmac.New(sha256.New, a.cookieProofKey[:])
	_, _ = mac.Write([]byte("switchyard/retirement-step-up/v1\x00" + kind + "\x00" + session.IdentityID + "\x00" + session.ID + "\x00" + flow + "\x00"))
	_, _ = mac.Write(cookie[:])
	_, _ = mac.Write(payload[:8])
	mac.Sum(payload[:8])
	return base64.RawURLEncoding.EncodeToString(payload[:])
}

func (a *Authenticator) validRetirementProof(kind, flow string, session SessionRef, cookie CookieProof, proof string, now time.Time) bool {
	if len(proof) != base64.RawURLEncoding.EncodedLen(8+sha256.Size) {
		return false
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(proof)
	if err != nil || len(payload) != 8+sha256.Size {
		return false
	}
	expires := time.Unix(int64(binary.BigEndian.Uint64(payload[:8])), 0)
	return now.Before(expires) && !expires.After(now.Add(retirementStepUpLifetime)) &&
		hmac.Equal([]byte(proof), []byte(a.retirementProof(kind, flow, session, cookie, expires)))
}

func (b *Browser) retirementSession(w http.ResponseWriter, r *http.Request) (SessionRef, CookieProof, func(), bool) {
	value, ok := extractCookie(r.Header.Values("Cookie"), b.auth.cookieName)
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return SessionRef{}, CookieProof{}, nil, false
	}
	session, err := b.auth.lookupSession(r.Context(), value)
	if err == nil {
		var release func()
		release, err = b.auth.sessions.Hold(r.Context(), session)
		if err == nil && release != nil {
			return session, b.auth.cookieProof(value), release, true
		}
	}
	if errors.Is(err, ErrInactive) || errors.Is(err, inventory.ErrUnauthenticated) {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
	} else {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
	}
	return SessionRef{}, CookieProof{}, nil, false
}

func (b *Browser) startRetirementStepUp(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.ContentLength != 0 {
		http.Error(w, "Invalid verification request", http.StatusBadRequest)
		return
	}
	session, cookie, release, ok := b.retirementSession(w, r)
	if !ok {
		return
	}
	defer release()
	if !b.admit(w, r, session.Account) {
		return
	}
	response, err := b.requestBrowserFlow(r, http.MethodGet, "/self-service/login/browser", "refresh=true", nil, true)
	if err != nil {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer response.Body.Close()
	body, err := browserResponseBody(response)
	flow, csrf := retirementRefreshFlow(body, "https://"+b.host)
	if err != nil || response.StatusCode != http.StatusOK || response.Header.Get("Location") != "" ||
		!validBrowserCookies(response) || flow == "" || csrf == "" {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, value := range response.Cookies() {
		if value.Name != b.auth.cookieName && value.Name != retirementStepUpCookie {
			http.SetCookie(w, value)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"flowId": flow, "csrfToken": csrf,
		"challenge": b.auth.retirementProof("flow", flow, session, cookie, time.Now().Add(retirementStepUpLifetime)),
	})
}

func retirementRefreshFlow(body []byte, origin string) (string, string) {
	var flow struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Refresh    bool   `json:"refresh"`
		RequestURL string `json:"request_url"`
		UI         struct {
			Action string `json:"action"`
			Method string `json:"method"`
			Nodes  []struct {
				Attributes struct {
					Name  string          `json:"name"`
					Type  string          `json:"type"`
					Value json.RawMessage `json:"value"`
				} `json:"attributes"`
			} `json:"nodes"`
		} `json:"ui"`
	}
	if json.Unmarshal(body, &flow) != nil || !canonicalUUID(flow.ID) || flow.Type != "browser" || !flow.Refresh ||
		flow.RequestURL != origin+"/self-service/login/browser?refresh=true" ||
		flow.UI.Method != http.MethodPost || flow.UI.Action != origin+"/self-service/login?flow="+flow.ID {
		return "", ""
	}
	var csrf string
	for _, node := range flow.UI.Nodes {
		a := node.Attributes
		if a.Name == "csrf_token" && a.Type == "hidden" {
			if csrf != "" || json.Unmarshal(a.Value, &csrf) != nil || csrf == "" || len(csrf) > 4096 {
				return "", ""
			}
		}
	}
	return flow.ID, csrf
}

func (b *Browser) finishRetirementStepUp(w http.ResponseWriter, r *http.Request) {
	flow, _ := strings.CutPrefix(r.URL.RawQuery, "flow=")
	if r.URL.RawQuery != "flow="+flow || !canonicalUUID(flow) {
		http.Error(w, "Invalid verification request", http.StatusBadRequest)
		return
	}
	body, err := readPasswordBody(w, r)
	if err != nil {
		http.Error(w, "Invalid verification request", http.StatusBadRequest)
		return
	}
	defer clear(body)
	var fields map[string]string
	if !strictJSON(body) || json.Unmarshal(body, &fields) != nil || len(fields) != 3 ||
		fields["password"] == "" || len(fields["password"]) > 72 || fields["csrf_token"] == "" || len(fields["csrf_token"]) > 4096 {
		http.Error(w, "Invalid verification request", http.StatusBadRequest)
		return
	}
	previous, cookie, release, ok := b.retirementSession(w, r)
	if !ok {
		return
	}
	allowed := b.auth.validRetirementProof("flow", flow, previous, cookie, fields["challenge"], time.Now())
	release()
	if !allowed {
		http.Error(w, "Password verification expired", http.StatusForbidden)
		return
	}
	if !b.admit(w, r, previous.Account) {
		return
	}
	password, _ := json.Marshal(map[string]string{
		"method": "password", "identifier": previous.Account,
		"password": fields["password"], "csrf_token": fields["csrf_token"],
	})
	defer clear(password)
	response, err := b.requestBrowserFlow(r, http.MethodPost, "/self-service/login", r.URL.RawQuery, password, true)
	if err != nil {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusBadRequest || response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusGone {
		http.Error(w, "Password verification rejected", http.StatusForbidden)
		return
	}
	data, err := browserResponseBody(response)
	if err != nil || response.StatusCode != http.StatusOK || response.Header.Get("Location") != "" || !validBrowserCookies(response) {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
		return
	}
	session, _, err := b.loginResponseSession(r.Context(), response, data, previous.Account)
	if err != nil || session.IdentityID != previous.IdentityID || session.ID != previous.ID {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
		return
	}
	// Kratos refreshes this session in place. Keep the admitted cookie so its
	// existing revocation proof stays valid, and recheck it after reauthentication.
	current, _, releaseCurrent, stillAdmitted := b.retirementSession(w, r)
	if !stillAdmitted {
		return
	}
	defer releaseCurrent()
	if current.ID != session.ID || current.IdentityID != session.IdentityID {
		http.Error(w, "Identity service unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, value := range response.Cookies() {
		if value.Name != b.auth.cookieName && value.Name != retirementStepUpCookie {
			http.SetCookie(w, value)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: retirementStepUpCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Value:  b.auth.retirementProof("verified", "", session, cookie, time.Now().Add(retirementStepUpLifetime)),
		MaxAge: int(retirementStepUpLifetime / time.Second)})
	w.WriteHeader(http.StatusNoContent)
}
