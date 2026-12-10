//go:build linux

package openwrt

import (
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestMosDNSCompatiblePatchBuildsAndCustomExecutable(t *testing.T) {
	binding, config, group := mosDNSFixture(t)
	for _, version := range []string{"v5.3.3", "v5.3.4", "v5.3.9-2-gabcdef0"} {
		if _, err := PrepareMosDNSPlan(binding, version, config, []domain.DNSDomainGroup{group}); err != nil {
			t.Fatalf("compatible %s: %v", version, err)
		}
	}
	for _, version := range []string{"v6.0.0", "v5.4.0", "v5.3.4-rc1", "unknown", "v5.3.4;echo bad"} {
		if _, err := PrepareMosDNSPlan(binding, version, config, []domain.DNSDomainGroup{group}); err == nil {
			t.Fatalf("unvalidated ABI/build %s accepted", version)
		}
	}
	const service = `{"mosdns":{"instances":{"main":{"running":true,"pid":123,"command":["/usr/local/bin/mosdns-v5.3.4","start","-c","/etc/mosdns/config_custom.yaml"]}}}}`
	if p, _, err := parseMosDNSService([]byte(service)); err != nil || p.Command[0] != "/usr/local/bin/mosdns-v5.3.4" {
		t.Fatal("running custom executable rejected", err)
	}
	for _, path := range []string{"mosdns", "/usr/local/../bin/mosdns"} {
		if _, _, err := parseMosDNSService([]byte(strings.ReplaceAll(service, "/usr/local/bin/mosdns-v5.3.4", path))); err == nil {
			t.Fatal("unbound executable accepted")
		}
	}
}

func TestNativeDeviceDefaultUCIHasNoInventedGateway(t *testing.T) {
	for _, family := range []string{"rule", "rule6"} {
		target, kind := "0.0.0.0/0", "route"
		if family == "rule6" {
			target, kind = "::/0", "route6"
		}
		raw := []byte(`{"values":{".anonymous":false,".name":"tun_default",".type":"` + kind + `","interface":"tun_net","target":"` + target + `","table":"100"}}`)
		if !matchesRoutedUCIDefault(raw, "tun_default", family, "tun_net", 100, netip.Addr{}) {
			t.Fatalf("device default rejected: %s", raw)
		}
		if matchesRoutedUCIDefault(raw, "tun_default", family, "tun_net", 100, netip.MustParseAddr("192.0.2.1")) {
			t.Fatal("missing gateway treated as a routed gateway")
		}
	}
}
