package inventory

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

const wgPortalTestKey = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="
const wgPortalTestSecret = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

func wgPortalServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

func wgPortalCredential() WGPortalCredential {
	return WGPortalCredential{Username: "switchyard-reader", APIToken: strings.Repeat("a", 48)}
}

func TestFetchWGPortalPeerNamesMatchesPublicKeys(t *testing.T) {
	var gotPath, gotAuth string
	server := wgPortalServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if r.Method != http.MethodGet {
			t.Fatalf("wg-portal must only be read, got %s", r.Method)
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Identifier": wgPortalTestKey, "DisplayName": "  客厅 NAS  ", "PrivateKey": wgPortalTestSecret, "PresharedKey": wgPortalTestSecret},
			{"Identifier": "second-key", "DisplayName": "laptop"},
			{"Identifier": "hidden", "DisplayName": "   "},
		})
	})
	names, err := FetchWGPortalPeerNames(t.Context(), WGPortalSource{BaseURL: server.URL}, wgPortalCredential(), []string{"wg0"})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/peer/by-interface/wg0" {
		t.Fatalf("read the wrong wg-portal path: %s", gotPath)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("switchyard-reader:"+strings.Repeat("a", 48)))
	if gotAuth != want {
		t.Fatal("wg-portal credentials did not use HTTP basic auth with the API token")
	}
	if names[wgPortalTestKey] != "客厅 NAS" || names["second-key"] != "laptop" || len(names) != 2 {
		t.Fatalf("peer display names were not matched by public key: %#v", names)
	}
	for key, name := range names {
		if strings.Contains(key, wgPortalTestSecret) || strings.Contains(name, wgPortalTestSecret) {
			t.Fatal("a private or pre-shared key leaked into the suggestions")
		}
	}
}

func TestFetchWGPortalPeerNamesUnreachableIsUnavailable(t *testing.T) {
	server := wgPortalServer(t, func(http.ResponseWriter, *http.Request) {})
	url := server.URL
	server.Close()
	if _, err := FetchWGPortalPeerNames(t.Context(), WGPortalSource{BaseURL: url}, wgPortalCredential(), []string{"wg0"}); err == nil {
		t.Fatal("an unreachable wg-portal returned suggestions")
	}
}

func TestFetchWGPortalPeerNamesRejectsMalformedResponses(t *testing.T) {
	for name, body := range map[string]func(w http.ResponseWriter){
		"not-json":     func(w http.ResponseWriter) { _, _ = w.Write([]byte("not json")) },
		"object":       func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"Identifier":"` + wgPortalTestKey + `"}`)) },
		"trailing":     func(w http.ResponseWriter) { _, _ = w.Write([]byte(`[{"Identifier":"k","DisplayName":"n"}] {}`)) },
		"wrong-status": func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) },
		"too-large": func(w http.ResponseWriter) {
			_, _ = w.Write([]byte(`[{"Identifier":"` + wgPortalTestKey + `","DisplayName":"` + strings.Repeat("x", wgPortalMaxBody) + `"}]`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := wgPortalServer(t, func(w http.ResponseWriter, r *http.Request) { body(w) })
			if _, err := FetchWGPortalPeerNames(t.Context(), WGPortalSource{BaseURL: server.URL}, wgPortalCredential(), []string{"wg0"}); err == nil {
				t.Fatal("malformed wg-portal response was accepted")
			}
		})
	}
}

func TestFetchWGPortalPeerNamesKeepsConflictsUnset(t *testing.T) {
	server := wgPortalServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Identifier":"dup","DisplayName":"first"},{"Identifier":"dup","DisplayName":"second"}]`))
	})
	names, err := FetchWGPortalPeerNames(t.Context(), WGPortalSource{BaseURL: server.URL}, wgPortalCredential(), []string{"wg0"})
	if err != nil || len(names) != 0 {
		t.Fatalf("conflicting display names must stay unset: %#v %v", names, err)
	}
}

func TestApplyWGPortalNamesNeverOverridesNativeNames(t *testing.T) {
	clients := []ClientCandidate{
		{Interface: "wg0", Client: domain.InventoryClient{Kind: "wireguard", LocalKey: "key-a"}},
		{Interface: "wg0", Client: domain.InventoryClient{Kind: "wireguard", LocalKey: "key-b", NativeName: "native-comment"}},
		{Interface: "lan", Client: domain.InventoryClient{Kind: "lan", LocalKey: "key-a"}},
	}
	got := ApplyWGPortalNames(clients, map[string]string{"key-a": "suggested", "key-b": "ignored"})
	if got[0].Client.NativeName != "suggested" || got[1].Client.NativeName != "native-comment" || got[2].Client.NativeName != "" {
		t.Fatalf("suggested alias was applied incorrectly: %#v", got)
	}
}

func TestFetchWGPortalPeerNamesRejectsUnsafeInterfaceSelection(t *testing.T) {
	for _, name := range []string{"", " wg0", "wg0/../x", "wg0?x=1"} {
		if _, err := FetchWGPortalPeerNames(t.Context(), WGPortalSource{BaseURL: "https://portal.example"}, wgPortalCredential(), []string{name}); err == nil {
			t.Fatalf("unsafe interface name %q was queried", name)
		}
	}
}
