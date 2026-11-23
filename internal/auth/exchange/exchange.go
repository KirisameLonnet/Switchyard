// Package exchange provides a bounded, explicitly configured OIDC token
// exchange. It does not implement identity verification or authorization.
package exchange

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"switchyard/internal/auth/login"
)

type Authentication string

const (
	AuthenticationNone              Authentication = "none"
	AuthenticationClientSecretBasic Authentication = "client_secret_basic"
	maxResponseBytes                               = 128 << 10
	maxTokenBytes                                  = 64 << 10
	maxHeaderBytes                                 = 32 << 10
	maxCredentialBytes                             = 4096
)

// ErrExchange reveals no request, response, network, endpoint or secret data.
var ErrExchange = errors.New("OIDC token exchange failed")
var ErrConfiguration = errors.New("invalid OIDC token exchange configuration")

// Config is trusted server configuration, never browser input. Credentials
// must be obtained and rotated through a secure deployment mechanism.
type Config struct {
	TokenEndpoint, ClientID, RedirectURI string
	Authentication                       Authentication
	ClientSecret                         string
}

type Exchanger struct {
	config Config
	client *http.Client
}

var _ login.Exchanger = (*Exchanger)(nil)

// New constructs an exchanger without contacting the endpoint. It disables
// proxy use, verifies TLS with system roots and does not follow redirects.
// Caller must protect Config.ClientSecret and trust the configured endpoint.
func New(config Config) (*Exchanger, error) { return newExchanger(config, nil) }

// roots exists only to test isolated TLS services; production New uses system
// roots. No caller can inject a transport, disable validation, or follow redirects.
func newExchanger(config Config, roots *x509.CertPool) (*Exchanger, error) {
	if !validHTTPS(config.TokenEndpoint, false) || !validHTTPS(config.RedirectURI, true) || !validText(config.ClientID, 1024) || strings.TrimSpace(config.ClientID) != config.ClientID {
		return nil, ErrConfiguration
	}
	switch config.Authentication {
	case AuthenticationNone:
		if config.ClientSecret != "" {
			return nil, ErrConfiguration
		}
	case AuthenticationClientSecretBasic:
		if !validText(config.ClientSecret, maxCredentialBytes) {
			return nil, ErrConfiguration
		}
	default:
		return nil, ErrConfiguration
	}
	if roots != nil {
		roots = roots.Clone()
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: maxHeaderBytes,
		DisableCompression:     true,
		IdleConnTimeout:        30 * time.Second,
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Exchanger{config: config, client: client}, nil
}

func validHTTPS(raw string, requirePath bool) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || strings.TrimSpace(raw) != raw || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return false
	}
	if requirePath && (u.Path == "" || u.Path == "/" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.EscapedPath(), "%\\")) {
		return false
	}
	return true
}

func validText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validCode(s string) bool {
	if len(s) == 0 || len(s) > maxCredentialBytes {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validVerifier(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

// Exchange performs one authorization-code request. The caller retains
// responsibility for browser binding, one-time transaction consumption and
// validation of the returned token's signature, issuer, audience and nonce.
// It returns no access or refresh tokens and never includes response content or
// underlying network errors in its errors.
func (e *Exchanger) Exchange(ctx context.Context, in login.ExchangeRequest) (string, error) {
	if e == nil || e.client == nil || ctx == nil || ctx.Err() != nil || in.TokenEndpoint != e.config.TokenEndpoint || in.ClientID != e.config.ClientID || in.RedirectURI != e.config.RedirectURI || !validCode(in.Code) || !validVerifier(in.PKCEVerifier) {
		return "", ErrExchange
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {in.Code}, "redirect_uri": {in.RedirectURI}, "code_verifier": {in.PKCEVerifier}}
	if e.config.Authentication == AuthenticationNone {
		form.Set("client_id", e.config.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.config.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", ErrExchange
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if e.config.Authentication == AuthenticationClientSecretBasic {
		req.SetBasicAuth(url.QueryEscape(e.config.ClientID), url.QueryEscape(e.config.ClientSecret))
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return "", ErrExchange
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ErrExchange
	}
	if len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 {
		return "", ErrExchange
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return "", ErrExchange
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes || !validJSON(body) {
		return "", ErrExchange
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil || obj == nil {
		return "", ErrExchange
	}
	for key := range obj {
		for _, standard := range []string{"id_token", "access_token", "refresh_token", "token_type", "expires_in", "scope"} {
			if strings.EqualFold(key, standard) && key != standard {
				return "", ErrExchange
			}
		}
	}
	var token string
	if json.Unmarshal(obj["id_token"], &token) != nil || len(token) == 0 || len(token) > maxTokenBytes {
		return "", ErrExchange
	}
	for i := range len(token) {
		if token[i] < 0x21 || token[i] > 0x7e {
			return "", ErrExchange
		}
	}
	if ctx.Err() != nil {
		return "", ErrExchange
	}
	return token, nil
}

// validJSON rejects duplicate object keys, malformed Unicode and excessive
// nesting, including in ignored extension fields.
func validJSON(b []byte) bool {
	if !validUnicode(b) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 32 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				key, ok := k.(string)
				key = strings.ToLower(key)
				if err != nil || !ok || seen[key] {
					return false
				}
				seen[key] = true
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case json.Delim('['):
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		case json.Delim('}'), json.Delim(']'):
			return false
		default:
			return true
		}
	}
	if !value(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func validUnicode(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	inString := false
	for i := 0; i < len(b); i++ {
		if !inString {
			if b[i] == '"' {
				inString = true
			}
			continue
		}
		if b[i] == '"' {
			inString = false
			continue
		}
		if b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) {
			return false
		}
		if b[i] != 'u' {
			continue
		}
		if i+4 >= len(b) {
			return false
		}
		unit, ok := hexUnit(b[i+1 : i+5])
		if !ok {
			return false
		}
		i += 4
		if unit >= 0xdc00 && unit <= 0xdfff {
			return false
		}
		if unit >= 0xd800 && unit <= 0xdbff {
			if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
				return false
			}
			low, ok := hexUnit(b[i+3 : i+7])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !inString
}

func hexUnit(b []byte) (uint16, bool) {
	var n uint16
	for _, c := range b {
		n <<= 4
		switch {
		case c >= '0' && c <= '9':
			n |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			n |= uint16(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			n |= uint16(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return n, true
}
