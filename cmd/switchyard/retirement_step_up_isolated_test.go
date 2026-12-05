//go:build switchyard_isolated_test

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

func serveTestRetirementStepUp(t *testing.T, ctx context.Context, client, peer *http.Client, password []byte) {
	t.Helper()
	const start = "/self-service/retirement-step-up/start"
	const finish = "/self-service/retirement-step-up/finish?flow="
	status, response := serveTestRequest(t, ctx, client, http.MethodPost, start, nil, true)
	var flow struct {
		FlowID, CSRFToken, Challenge string
	}
	if status != http.StatusOK || json.Unmarshal(response, &flow) != nil || flow.FlowID == "" || flow.CSRFToken == "" || flow.Challenge == "" {
		t.Fatalf("retirement password verification flow returned %d", status)
	}
	request := func(password, challenge string) int {
		body := []byte(testJSON(t, map[string]string{"password": password, "csrf_token": flow.CSRFToken, "challenge": challenge}))
		defer clear(body)
		status, _ := serveTestRequest(t, ctx, peer, http.MethodPost, finish+flow.FlowID, body, true)
		return status
	}
	if got := request(string(password), "invalid"); got != http.StatusForbidden {
		t.Fatalf("unbound retirement verification returned %d", got)
	}
	if got := request("incorrect-fixture-password", flow.Challenge); got != http.StatusForbidden {
		t.Fatalf("incorrect password returned %d", got)
	}
	if got := request(string(password), flow.Challenge); got != http.StatusNoContent {
		t.Fatalf("retirement password verification returned %d", got)
	}
	origin, _ := url.Parse(serveTestOrigin)
	for _, cookie := range client.Jar.Cookies(origin) {
		if cookie.Name == "__Host-switchyard-retirement-step-up" && cookie.Value != "" {
			t.Log("real password refresh across two replicas issued a retirement-specific proof")
			return
		}
	}
	t.Fatal("retirement verification proof was not issued")
}
