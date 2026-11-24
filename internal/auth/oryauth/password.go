package oryauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"switchyard/internal/service/inventory"
)

const passwordSettingsPath = "/self-service/settings"
const passwordRecoveryPath = "/self-service/settings/recover"

type settingsFlow struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	State    string `json:"state"`
	Identity struct {
		ID string `json:"id"`
	} `json:"identity"`
	UI struct {
		Action string `json:"action"`
		Nodes  []struct {
			Group      string `json:"group"`
			Attributes struct {
				Name string `json:"name"`
			} `json:"attributes"`
			Messages []struct {
				ID   int    `json:"id"`
				Type string `json:"type"`
			} `json:"messages"`
		} `json:"nodes"`
	} `json:"ui"`
}

func (b *Browser) readSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !validBrowserQuery(r.URL) {
		http.Error(w, "Invalid password settings request", http.StatusBadRequest)
		return
	}
	session, err := b.auth.requestSession(r)
	if err != nil {
		writeSettingsError(w, err)
		return
	}
	release, err := b.auth.sessions.Hold(r.Context(), session)
	if err != nil {
		writeSettingsError(w, err)
		return
	}
	if release == nil {
		writeSettingsError(w, ErrUnavailable)
		return
	}
	defer release()
	b.proxy(w, r, http.MethodGet, r.URL.Path, r.URL.RawQuery, nil, nil)
}

func (b *Browser) changePassword(w http.ResponseWriter, r *http.Request) {
	if !validBrowserQuery(r.URL) {
		http.Error(w, "Invalid password settings request", http.StatusBadRequest)
		return
	}
	session, err := b.auth.requestSession(r)
	if err != nil {
		writeSettingsError(w, err)
		return
	}
	flow := strings.TrimPrefix(r.URL.RawQuery, "flow=")
	if r.URL.Path == passwordRecoveryPath {
		if r.ContentLength != 0 {
			http.Error(w, "Invalid password recovery request", http.StatusBadRequest)
			return
		}
		status, state, _, err := b.settingsRequest(r, http.MethodGet, passwordSettingsPath+"/flows", "id="+flow, nil, session, flow)
		if err != nil || status != http.StatusOK || state.State != "success" {
			writeSettingsError(w, ErrUnavailable)
			return
		}
		b.finishPassword(w, r, session, flow, true, http.StatusNoContent)
		return
	}
	body, err := readPasswordBody(w, r)
	if err != nil {
		http.Error(w, "Invalid password settings request", http.StatusBadRequest)
		return
	}
	defer clear(body)
	var fields map[string]string
	if !strictJSON(body) || json.Unmarshal(body, &fields) != nil || len(fields) != 3 ||
		fields["method"] != "password" || fields["csrf_token"] == "" ||
		len(fields["password"]) < 12 || len(fields["password"]) > 72 {
		http.Error(w, "Invalid password settings request", http.StatusBadRequest)
		return
	}
	if !b.admit(w, r, session.Account) {
		return
	}
	status, state, _, err := b.settingsRequest(r, http.MethodGet, passwordSettingsPath+"/flows", "id="+flow, nil, session, flow)
	if err != nil || status >= 500 {
		writeSettingsError(w, ErrUnavailable)
		return
	}
	if status != http.StatusOK || state.State != "show_form" ||
		state.UI.Action != "https://"+b.host+passwordSettingsPath+"?flow="+flow {
		http.Error(w, "Password settings flow rejected", http.StatusBadRequest)
		return
	}
	if err := b.auth.sessions.BeginPasswordChange(r.Context(), session, flow); err != nil {
		writeSettingsError(w, err)
		return
	}
	status, state, errorID, err := b.settingsRequest(r, http.MethodPost, passwordSettingsPath, r.URL.RawQuery, body, session, flow)
	switch {
	case err != nil:
		writeSettingsError(w, err)
	case status == http.StatusOK && state.State == "success":
		b.finishPassword(w, r, session, flow, true, http.StatusNoContent)
	case status == http.StatusBadRequest && state.passwordRejected():
		b.finishPassword(w, r, session, flow, false, status)
	case status == http.StatusForbidden && (errorID == "session_refresh_required" || errorID == "security_csrf_violation"):
		b.finishPassword(w, r, session, flow, false, status)
	default:
		writeSettingsError(w, ErrUnavailable)
	}
}

func (b *Browser) settingsRequest(r *http.Request, method, path, query string, body []byte, session SessionRef, flow string) (int, settingsFlow, string, error) {
	response, err := b.request(r, method, path, query, body)
	if err != nil {
		return 0, settingsFlow{}, "", ErrUnavailable
	}
	defer response.Body.Close()
	data, err := browserResponseBody(response)
	if err != nil || response.Header.Get("Location") != "" {
		return 0, settingsFlow{}, "", ErrUnavailable
	}
	var parsed settingsFlow
	var envelope struct {
		Error struct {
			ID string `json:"id"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &parsed) != nil || json.Unmarshal(data, &envelope) != nil {
		return 0, settingsFlow{}, "", ErrUnavailable
	}
	if parsed.ID != flow || parsed.Identity.ID != session.IdentityID || parsed.Type != "browser" {
		parsed = settingsFlow{}
	}
	return response.StatusCode, parsed, envelope.Error.ID, nil
}

func (f settingsFlow) passwordRejected() bool {
	if f.State != "show_form" {
		return false
	}
	for _, node := range f.UI.Nodes {
		if node.Group != "password" || node.Attributes.Name != "password" {
			continue
		}
		for _, message := range node.Messages {
			if message.Type != "error" {
				continue
			}
			// Kratos v26.2.0 emits these password validation errors
			// before its identity manager persists credentials.
			switch message.ID {
			case 4000005, 4000031, 4000032, 4000033, 4000034, 4000039:
				return true
			}
		}
	}
	return false
}

func (b *Browser) finishPassword(w http.ResponseWriter, r *http.Request, session SessionRef, flow string, applied bool, status int) {
	if err := b.auth.sessions.FinishPasswordChange(context.WithoutCancel(r.Context()), session, flow, applied); err != nil {
		writeSettingsError(w, err)
		return
	}
	if !applied {
		http.Error(w, "Password settings rejected", status)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: b.auth.cookieName, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		MaxAge: -1, Expires: time.Unix(1, 0).UTC(),
	})
	w.WriteHeader(status)
}

func writeSettingsError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrInactive) || errors.Is(err, inventory.ErrUnauthenticated) {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	http.Error(w, "Password settings unavailable", http.StatusServiceUnavailable)
}
