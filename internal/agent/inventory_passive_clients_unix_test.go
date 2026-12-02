//go:build linux || freebsd

package agent

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

func TestPassiveClientsUseLeaseAndIndividualPeerEvidence(t *testing.T) {
	now := time.Unix(5000, 0)
	interfaces := passiveClientInterfaces{
		lan:       map[string]bool{"downstream": true},
		own:       map[string]bool{"downstream/192.0.2.1": true},
		wireGuard: []string{"remote"},
	}
	lan := passiveLANClients(interfaces, []inventory.ClientEvidence{
		{Interface: "downstream", Address: "192.0.2.10", MAC: "02:00:00:00:00:01", Hostname: "leased-device", Source: "dhcp-v4"},
		{Interface: "downstream", Address: "192.0.2.1", MAC: "02:00:00:00:00:02", Source: "dhcp-v4"},
		{Interface: "upstream", Address: "192.0.2.22", MAC: "02:00:00:00:00:03", Source: "dhcp-v4"},
	}, []inventory.ClientEvidence{
		{Interface: "downstream", Address: "192.0.2.10", MAC: "02:00:00:00:00:04", Source: "neighbor-v4"},
		{Interface: "downstream", Address: "192.0.2.20", MAC: "02:00:00:00:00:05", Source: "neighbor-v4"},
	}, now)
	if len(lan) != 1 || lan[0].Client.NativeName != "leased-device" || lan[0].Client.State != "conflict" ||
		lan[0].Client.Visibility != domain.SubjectVisibilityUnknown {
		t.Fatalf("lease conflicts or evidence boundary lost: %+v", lan)
	}
	wg := nativeWireGuardClientSample{}
	for i, prefix := range []string{"198.51.100.7/32", "198.51.100.0/24", "198.51.100.5/32", "198.51.100.5/32"} {
		key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32))
		wg.allowed = fmt.Appendf(wg.allowed, "remote\t%s\t%s\n", key, prefix)
		wg.handshakes = fmt.Appendf(wg.handshakes, "remote\t%s\t%d\n", key, now.Unix()-1)
	}
	tunneled := passiveWireGuardClients(interfaces, wg, now)
	if len(tunneled) != 1 || tunneled[0].Client.State != "recent-handshake" || tunneled[0].Client.Addresses[0] != "198.51.100.7/32" {
		t.Fatalf("ambiguous peer or aggregate auto-discovered: %+v", tunneled)
	}
	census := passiveCensus(append(lan, tunneled...))
	if census == nil || !census.automatic || len(census.Interfaces) != 2 || len(census.Coverage) != 2 || passiveCensus(nil) != nil {
		t.Fatalf("incorrect claimed discovery evidence: %+v", census)
	}
}
