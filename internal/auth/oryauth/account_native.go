package oryauth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"unicode/utf8"

	ory "github.com/ory/kratos-client-go/v26"
)

var (
	ErrAccountProvisionConflict = errors.New("identity or account creation operation already exists")
	ErrAccountProvisionRejected = errors.New("identity provider rejected the account details")
)

func ValidLocalAccountName(username string) bool { return validAccount(username) }

func ValidNewLocalPassword(password []byte) bool {
	return len(password) >= 12 && len(password) <= 72 && utf8.Valid(password) && bytes.IndexByte(password, 0) < 0
}

// ProvisionAccount reconciles the result under the durable operation ID
// reserved by its caller. Kratos's unique external ID prevents duplicate
// identities when the POST response is lost.
func (r *NativePasswordRecovery) ProvisionAccount(ctx context.Context, username, operation string, password []byte) (string, error) {
	if !validAccount(username) || !canonicalUUID(operation) || !ValidNewLocalPassword(password) {
		return "", ErrAccountProvisionRejected
	}
	const prefix = "http://kratos-reset/admin/identities"
	external := "switchyard:local-account:v1:" + operation
	lookup := func() (string, error) {
		query := url.Values{"credentials_identifier": []string{username}, "page_size": []string{"2"}}
		var identities []ory.Identity
		status, err := resetRequest(ctx, r.admin, http.MethodGet, prefix+"?"+query.Encode(), "", nil, &identities)
		if err != nil || status != http.StatusOK || identities == nil {
			return "", ErrNativeReset
		}
		if len(identities) == 0 {
			return "", nil
		}
		identity := identities[0]
		traits, _ := identity.Traits.(map[string]any)
		if len(identities) != 1 || !canonicalUUID(identity.Id) || identity.GetExternalId() != external ||
			identity.GetSchemaId() != "default" || identity.GetState() != "active" || traits["username"] != username {
			return "", ErrAccountProvisionConflict
		}
		return identity.Id, nil
	}
	identity, err := lookup()
	if err != nil || identity != "" {
		return identity, err
	}
	payload := map[string]any{
		"schema_id":   "default",
		"external_id": external,
		"traits":      map[string]string{"username": username},
		"credentials": map[string]any{
			"password": map[string]any{"config": map[string]string{"password": string(password)}},
		},
	}
	status, _ := resetRequest(ctx, r.admin, http.MethodPost, prefix, "", payload, nil)
	identity, err = lookup()
	if identity != "" || err != nil {
		return identity, err
	}
	switch status {
	case http.StatusConflict:
		return "", ErrAccountProvisionConflict
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return "", ErrAccountProvisionRejected
	default:
		return "", ErrNativeReset
	}
}
