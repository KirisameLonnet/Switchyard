// Package admininit initializes the first administrator through a protected
// Ory Kratos admin connection and a durable bootstrap ledger.
package admininit

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	maxAdminListBytes = 128 << 10
	timeout           = 3 * time.Second
	// defaultSchemaID is the pinned identity schema the deployed Kratos
	// configuration declares as default. A deployment using another schema
	// name must not reuse this package unchanged.
	defaultSchemaID = "default"
)

// ErrUnavailable reports any transport, status, content-type, parse or
// verification failure. It never reports why: a failing check is not a
// diagnosis.
var ErrUnavailable = errors.New("admin initialization unavailable")

// ErrAdminExists means the identity store is not empty, so the one-shot
// first-administrator initialization can no longer run on this store.
var ErrAdminExists = errors.New("first administrator already exists")

type record struct {
	ID            string `json:"id"`
	State         string `json:"state"`
	SchemaID      string `json:"schema_id"`
	ExternalID    string `json:"external_id"`
	MetadataAdmin struct {
		Operation string `json:"switchyard_bootstrap_operation"`
	} `json:"metadata_admin"`
	Traits struct {
		Username string `json:"username"`
	} `json:"traits"`
}

// Initializer is the administrative HTTP client.
type Initializer struct {
	base   string
	client *http.Client
}

// New is retained for component tests using a disposable Kratos TCP endpoint.
// The product bootstrap entry point uses NewBootstrap.
func New(endpoint string) (*Initializer, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, ErrUnavailable
	}
	host, port, err := net.SplitHostPort(u.Host)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() || port == "" {
		return nil, ErrUnavailable
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: timeout,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     30 * time.Second,
	}
	if u.Scheme == "https" {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		transport.TLSClientConfig.InsecureSkipVerify = false
	}
	return &Initializer{
		base: u.Scheme + "://" + u.Host,
		client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			// A redirect is a failure, never a hop.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Initialize verifies the store is empty, creates the first account and
// then verifies that exactly the created account is now in the store. If
// that final verification fails, the created account is deleted so the
// store returns to its prior state; the failure still reports
// ErrUnavailable. The username and password are supplied by a protected
// local channel: neither is ever returned or included in an error, and
// the password never appears in a request URL.
func (i *Initializer) Initialize(ctx context.Context, username, password string) (string, error) {
	if i == nil || i.client == nil || ctx == nil {
		return "", ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !validUsername(username) || !validSecret(password) {
		return "", ErrUnavailable
	}
	records, err := i.list(ctx)
	if err != nil {
		return "", err
	}
	if len(records) != 0 {
		return "", ErrAdminExists
	}
	created, err := i.create(ctx, username, password, "")
	if err != nil {
		return "", err
	}
	records, err = i.list(ctx)
	if err != nil {
		return "", err
	}
	if len(records) != 1 || records[0].ID != created || records[0].State != "active" || records[0].SchemaID != defaultSchemaID || records[0].Traits.Username != username {
		_ = i.delete(ctx, created)
		return "", ErrUnavailable
	}
	return created, nil
}

// list reads the admin identity list. It enforces no query, no redirect,
// the JSON content type and a bounded, parsable body.
func (i *Initializer) list(ctx context.Context) ([]record, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, i.base+"/admin/identities", nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	res, err := i.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAdminListBytes+1))
	if err != nil || len(body) > maxAdminListBytes {
		return nil, ErrUnavailable
	}
	if res.StatusCode != http.StatusOK || !jsonCT(res) {
		return nil, ErrUnavailable
	}
	for _, link := range res.Header.Values("Link") {
		if strings.Contains(link, `rel="next"`) {
			return nil, ErrUnavailable
		}
	}
	var records []record
	if json.Unmarshal(body, &records) != nil || records == nil {
		return nil, ErrUnavailable
	}
	return records, nil
}

func (i *Initializer) create(ctx context.Context, username, password, operation string) (string, error) {
	fields := map[string]any{
		"schema_id": defaultSchemaID,
		"traits":    map[string]any{"username": username},
		"credentials": map[string]any{
			"password": map[string]any{"config": map[string]any{"password": password}},
		},
	}
	if operation != "" {
		fields["external_id"] = bootstrapExternalID
		fields["metadata_admin"] = map[string]string{"switchyard_bootstrap_operation": operation}
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		return "", ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.base+"/admin/identities", strings.NewReader(string(payload)))
	if err != nil {
		return "", ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	res, err := i.client.Do(req)
	if err != nil {
		return "", ErrUnavailable
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAdminListBytes+1))
	if err != nil || len(body) > maxAdminListBytes {
		return "", ErrUnavailable
	}
	if res.StatusCode != http.StatusCreated || !jsonCT(res) {
		return "", ErrUnavailable
	}
	var created record
	if json.Unmarshal(body, &created) != nil {
		return "", ErrUnavailable
	}
	if !canonicalUUID(created.ID) || created.State != "active" || created.SchemaID != defaultSchemaID || created.Traits.Username != username || strings.Contains(string(body), password) {
		return "", ErrUnavailable
	}
	return created.ID, nil
}

// delete removes the account created by a failed attempt so the store
// returns to its prior state and the one-shot initialization can be
// retried without manual reconciliation. A 404 means the account is
// already gone, which is the desired end state; any other non-success
// status fails closed.
func (i *Initializer) delete(ctx context.Context, id string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, i.base+"/admin/identities/"+id, nil)
	if err != nil {
		return ErrUnavailable
	}
	res, err := i.client.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxAdminListBytes+1))
	switch res.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return nil
	}
	return ErrUnavailable
}

func canonicalUUID(value string) bool {
	u, err := uuid.Parse(value)
	return err == nil && u != uuid.Nil && u.String() == value
}

// jsonCT accepts exactly the application/json media type, optionally
// with a utf-8 charset label. Anything other parameters or types fail
// closed.
func jsonCT(res *http.Response) bool {
	mt, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" || len(params) > 1 {
		return false
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return false
		}
	}
	return true
}

// validUsername enforces the pinned identity schema constraint: 3 to 64
// characters of lowercase letters, digits, dot, underscore or hyphen, with
// no leading, trailing or repeated separators.
func validUsername(value string) bool {
	if len(value) < 3 || len(value) > 64 {
		return false
	}
	if value[0] == '-' || value[0] == '.' || value[0] == '_' || value[len(value)-1] == '-' || value[len(value)-1] == '.' || value[len(value)-1] == '_' {
		return false
	}
	if strings.Contains(value, "--") || strings.Contains(value, "..") || strings.Contains(value, "__") {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

// validSecret accepts a bounded printable ASCII secret without
// whitespace or control characters. It does not re-verify Argon2
// parameters; the deployed Kratos hasher configuration is authoritative.
func validSecret(value string) bool {
	if len(value) < 16 || len(value) > 72 {
		return false
	}
	for _, r := range value {
		if r <= ' ' || r > 0x7e || r == 0x7f {
			return false
		}
	}
	return true
}
