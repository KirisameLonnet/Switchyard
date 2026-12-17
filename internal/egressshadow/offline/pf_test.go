package offline

import (
	"strings"
	"testing"

	"switchyard/internal/egressshadow/pf"
	"switchyard/internal/takeoverbundle"
)

func pfBundle() *takeoverbundle.Bundle {
	return &takeoverbundle.Bundle{Base: "b", Files: map[string][]byte{
		"MANIFEST.txt": []byte("role=opnsense\n"),
		"pf/rules.txt": []byte(`pass in quick on bridge0 route-to (wg0 10.20.0.1) inet from (bridge0:network) to <remote> flags S/SA keep state
pass in quick on bridge0 inet from (bridge0:network) to <big> flags S/SA keep state
pass in quick on bridge0 inet from (bridge0:network) to <missing> flags S/SA keep state
`),
		"pf/tables/remote.txt": []byte("count=1\n   203.0.113.0/24\n"),
		"pf/tables/big.txt":    []byte("count=500\n   198.51.100.0/24\n"),
		"net/netstat-route4.txt": []byte("Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n" +
			"default 192.0.2.1 UGS vtnet0\n"),
		"net/ifconfig.txt": []byte("bridge0: flags=1 mtu 1500\n\tinet 10.20.10.1 netmask 0xffffff00 broadcast 10.20.10.255\n"),
	}}
}

func TestOPNsenseBundleReplaysPF(t *testing.T) {
	s, err := FromBundle(pfBundle())
	if err != nil || s.PF == nil {
		t.Fatalf("snapshot %+v err %v", s, err)
	}
	got, err := s.Observe(probe("bridge0", "10.20.10.9", "203.0.113.5"), identity)
	if err != nil || got.NativeName != "wg0" || !strings.Contains(got.Probe, "pf-route-to") {
		t.Fatalf("route-to flow %+v err %v", got, err)
	}
	// a hit in a truncated table is proven; its rule has no route-to, so the routing table decides
	got, err = s.Observe(probe("bridge0", "10.20.10.9", "198.51.100.7"), identity)
	if err != nil || got.NativeName != "vtnet0" {
		t.Fatalf("truncated table hit %+v err %v", got, err)
	}
	// a miss in a truncated table and an absent table are not proven; both outcomes
	// happen to be the routing-table egress here, so give the rules distinct outcomes.
	s.PF.Rules = ruleSet(t, `pass in quick on bridge0 route-to (wg0 10.20.0.1) inet from any to <big> keep state
pass in quick on bridge0 inet from any to <missing> keep state
`)
	if _, err := s.Observe(probe("bridge0", "10.20.10.9", "192.0.2.50"), identity); err == nil ||
		!strings.Contains(err.Error(), "holds 1 of 500") {
		t.Fatalf("truncated miss must be unknown: %v", err)
	}
}

func TestPFBundleMissingEvidenceIsAnError(t *testing.T) {
	b := pfBundle()
	delete(b.Files, "net/ifconfig.txt")
	if _, err := FromBundle(b); err == nil {
		t.Fatal("bundle without ifconfig replayed")
	}
}

func ruleSet(t *testing.T, text string) []pf.Rule {
	t.Helper()
	return pf.ParseRules(text)
}
