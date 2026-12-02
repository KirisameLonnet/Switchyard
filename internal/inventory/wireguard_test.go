package inventory

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestWireGuardEvidenceCollectsOnlyDigestsAndCanonicalPrefixes(t *testing.T) {
	local := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	peer := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	client := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("c", 32)))
	keys := "wg0\t" + local + "\n"
	allowed := "wg0\t" + peer + "\t2001:db8::/64 198.51.100.0/24\nwg0\t" + client + "\t(none)\n"
	times := "wg0\t" + peer + "\t1800000000\nwg0\t" + client + "\t0\n"
	snapshot, err := ParseWireGuardEvidence([]byte(keys), []byte(allowed), []byte(times))
	if err != nil || snapshot["wg0"] == nil || len(snapshot["wg0"].Peers) != 2 {
		t.Fatalf("unexpected public census: %+v %v", snapshot, err)
	}
	n := slices.IndexFunc(snapshot["wg0"].Peers, func(p domain.InventoryWireGuardPeer) bool { return p.LastHandshakeUnix != 0 })
	if n < 0 || snapshot["wg0"].Peers[n].AllowedIPs[0].String() != "198.51.100.0/24" {
		t.Fatal("address families must be parsed from whitespace-delimited AllowedIPs")
	}
	raw, _ := json.Marshal(snapshot)
	if strings.Contains(string(raw), peer) || strings.Contains(string(raw), local) || strings.Contains(string(raw), client) {
		t.Fatal("raw public key exported from collector")
	}
	for _, corrupt := range []string{times + times, "", strings.Replace(times, "1800000000", "-1", 1)} {
		if _, err := ParseWireGuardEvidence([]byte(keys), []byte(allowed), []byte(corrupt)); err == nil {
			t.Fatal("mismatched peer set or invalid handshake accepted")
		}
	}
}
