//go:build linux

package openwrt

import (
	"errors"
	"strings"
	"testing"
)

func TestNativeInventoryKeepsUCIIdentityAndDynamicBoundaries(t *testing.T) {
	const declarations = `{"values":{"lan":{".name":"lan",".type":"interface",".anonymous":false,"description":"UCI native description"},"offline":{".name":"offline",".type":"interface",".anonymous":false},"globals":{".name":"globals",".type":"globals"}}}`
	const status = `{"interface":[{"interface":"lan","device":"br-lan","l3_device":"br-lan","proto":"static","up":true,"available":true,"pending":false,"dynamic":false},{"interface":"wan_6","device":"eth0","l3_device":"eth0","proto":"dhcpv6","up":true,"available":true,"pending":false,"dynamic":true}]}`
	rows, err := parseInventoryInterfaces([]byte(declarations), []byte(status))
	if err != nil || len(rows) != 3 || rows[0].Name != "lan" || rows[0].ConfigurationID != "network/lan" || rows[0].Description != "UCI native description" ||
		rows[0].Runtime.L3Device != "br-lan" || rows[1].Name != "offline" || rows[1].Runtime != nil || rows[2].Name != "wan_6" || rows[2].ConfigurationID != "" {
		t.Fatalf("native models were merged or dropped: %+v %v", rows, err)
	}
	for _, bad := range []string{strings.Replace(declarations, `".anonymous":false`, `".anonymous":null`, 1), strings.Replace(declarations, `"description":"UCI native description"`, `"description":null`, 1), strings.Replace(declarations, `".name":"lan"`, `".name":"renamed"`, 1)} {
		if _, err := parseInventoryInterfaces([]byte(bad), []byte(status)); !errors.Is(err, ErrObservation) {
			t.Fatalf("ambiguous UCI model accepted: %v", err)
		}
	}
	if _, err := parseInventoryInterfaces([]byte(declarations), []byte(strings.Replace(status, `"dynamic":true`, `"dynamic":false`, 1))); !errors.Is(err, ErrChanged) {
		t.Fatalf("uncommitted static interface hidden: %v", err)
	}
	anonymous := strings.Replace(declarations, `".anonymous":false`, `".anonymous":true`, 1)
	rows, err = parseInventoryInterfaces([]byte(anonymous), []byte(status))
	if err != nil || rows[0].ConfigurationID != "" {
		t.Fatalf("anonymous allocator key was advertised as a durable configuration identity: %+v %v", rows, err)
	}
}
