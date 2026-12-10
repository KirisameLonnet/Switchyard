//go:build linux || freebsd

package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

func wgPortalCensusRow() inventory.ClientCandidate {
	return inventory.ClientCandidate{Interface: "wg0", Client: domain.InventoryClient{
		Kind: "wireguard", LocalKey: "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=",
		Addresses: []string{"10.11.12.2/32"}, Sources: []string{"wireguard-allowed-ips"},
		Visibility: domain.SubjectIndividual, State: "configured"}}
}

func TestApplyWGPortalNamesUsesPrivateCredentialFile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/peer/by-interface/wg0" {
			t.Fatalf("unexpected wg-portal path: %s", r.URL.Path)
		}
		username, token, ok := r.BasicAuth()
		if !ok || username != "reader" || token != "private-api-token-value" {
			t.Fatal("wg-portal request did not carry the private credentials")
		}
		_, _ = w.Write([]byte(`[{"Identifier":"TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=","DisplayName":"客厅 NAS","PrivateKey":"secret-private","PresharedKey":"secret-psk"}]`))
	}))
	defer server.Close()
	directory := t.TempDir()
	credentialPath := filepath.Join(directory, "wg-portal.json")
	if err := os.WriteFile(credentialPath, []byte(`{"username":"reader","apiToken":"private-api-token-value"}`), 0600); err != nil {
		t.Fatal(err)
	}
	census := &NativeClientCensus{Interfaces: []string{"wg0"}, Clients: []inventory.ClientCandidate{wgPortalCensusRow()}}
	if err := applyWGPortalNames(t.Context(), &inventory.WGPortalSource{BaseURL: server.URL, CredentialsFile: credentialPath}, census); err != nil {
		t.Fatal(err)
	}
	if census.Clients[0].Client.NativeName != "客厅 NAS" {
		t.Fatalf("suggested alias was not applied: %#v", census.Clients)
	}
	raw, err := json.Marshal(census)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-api-token-value", "secret-private", "secret-psk"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("credential or key leaked into the census report: %s", raw)
		}
	}
}

func TestApplyWGPortalNamesFailureKeepsDiscovery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := server.URL
	server.Close()
	directory := t.TempDir()
	credentialPath := filepath.Join(directory, "wg-portal.json")
	if err := os.WriteFile(credentialPath, []byte(`{"username":"reader","apiToken":"token"}`), 0600); err != nil {
		t.Fatal(err)
	}
	census := &NativeClientCensus{Interfaces: []string{"wg0"}, Clients: []inventory.ClientCandidate{wgPortalCensusRow()}}
	if err := applyWGPortalNames(t.Context(), &inventory.WGPortalSource{BaseURL: url, CredentialsFile: credentialPath}, census); err == nil {
		t.Fatal("unreachable wg-portal reported success")
	}
	if len(census.Clients) != 1 || census.Clients[0].Client.NativeName != "" {
		t.Fatal("unreachable wg-portal changed the discovered clients")
	}
}

func TestApplyWGPortalNamesRejectsWorldReadableCredential(t *testing.T) {
	directory := t.TempDir()
	credentialPath := filepath.Join(directory, "wg-portal.json")
	if err := os.WriteFile(credentialPath, []byte(`{"username":"reader","apiToken":"token"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// The test process may run with a restrictive umask; set the group/world
	// bits explicitly to prove they are rejected.
	if err := os.Chmod(credentialPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readWGPortalCredential(credentialPath); err == nil {
		t.Fatal("credentials file with group/world access was accepted")
	}
}
