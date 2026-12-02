package oryauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestProvisionAccountReconcilesLostCreateResponse(t *testing.T) {
	const operation = "e3116f19-7959-4e18-8f43-e905205c8d4b"
	const identity = "9af061b7-a186-4cc8-a776-0ab4b5902a28"
	const external = "switchyard:local-account:v1:" + operation
	const account = "operator"
	posts := 0
	native := &NativePasswordRecovery{admin: &http.Client{Transport: accountTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/admin/identities" {
			t.Fatalf("unexpected provider path %s", r.URL.Path)
		}
		switch r.Method {
		case http.MethodGet:
			if r.URL.Query().Get("credentials_identifier") != account {
				t.Fatalf("not an exact account lookup: %s", r.URL.RawQuery)
			}
			if posts == 0 {
				return accountTestJSON("[]"), nil
			}
			return accountTestJSON(`[{"id":"` + identity + `","external_id":"` + external +
				`","schema_id":"default","schema_url":"https://example.test/schemas/default","state":"active","traits":{"username":"operator"}}]`), nil
		case http.MethodPost:
			posts++
			var request struct {
				External string `json:"external_id"`
				Traits   struct {
					Username string `json:"username"`
				} `json:"traits"`
			}
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.External != external || request.Traits.Username != account {
				t.Fatal("provider create did not bind the selected identity operation")
			}
			return nil, io.ErrUnexpectedEOF
		default:
			t.Fatalf("unexpected method %s", r.Method)
			return nil, io.ErrUnexpectedEOF
		}
	})}}
	password := []byte("unit-test-example-password")
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if id, err := native.ProvisionAccount(ctx, account, operation, password); id != identity || err != nil {
			t.Fatalf("call %d: provisioned %q, %v", i, id, err)
		}
	}
	if id, err := native.ProvisionAccount(ctx, account, identity, password); id != "" || !errors.Is(err, ErrAccountProvisionConflict) {
		t.Fatalf("a new operation adopted an existing account: %q, %v", id, err)
	}
	if posts != 1 {
		t.Fatalf("unexpected number of provider POST calls: %d", posts)
	}
}

type accountTestTransport func(*http.Request) (*http.Response, error)

func (t accountTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }

func accountTestJSON(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}
