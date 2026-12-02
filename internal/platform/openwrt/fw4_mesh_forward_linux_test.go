//go:build linux

package openwrt

import (
	"errors"
	"strings"
	"testing"
)

func TestMeshRequiresVendorForwardingOnTheSelectedInterfaces(t *testing.T) {
	zones := `{"values":{"tunnel":{"name":"tun","network":["old_wg","mesh_wg"]},"exit":{"name":"wan","network":"wan"}}}`
	active := `{"nftables":[
	  {"rule":{"family":"inet","table":"fw4","chain":"forward","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":{"set":["old_wg","mesh_wg"]}}},{"jump":{"target":"forward_tun"}}]}},
	  {"rule":{"family":"inet","table":"fw4","chain":"forward_tun","expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"jump":{"target":"accept_to_wan"}}]}},
	  {"rule":{"family":"inet","table":"fw4","chain":"accept_to_wan","expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth1"}},{"counter":null},{"accept":null}]}}
	]}`
	ingress, egress := fw4MeshInterface{"mesh_wg", "mesh_wg"}, fw4MeshInterface{"wan", "eth1"}
	for _, tc := range []struct {
		name, zones, active, family string
		want                        error
	}{
		{"matching handoff", zones, active, "ipv4", nil},
		{"tunnel absent from the committed zone", strings.Replace(zones, `,"mesh_wg"`, "", 1), active, "ipv4", ErrMeshForwarding},
		{"tunnel absent from the active hook", zones, strings.Replace(active, `,"mesh_wg"`, "", 1), "ipv4", ErrMeshForwarding},
		{"different IP family", zones, active, "ipv6", ErrMeshForwarding},
		{"different exit device", zones, strings.Replace(active, "eth1", "tun1", 1), "ipv4", ErrMeshForwarding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkFW4MeshForwarding([]byte(tc.zones), []byte(tc.active), ingress, egress, tc.family); !errors.Is(err, tc.want) {
				t.Fatalf("zone verification returned %v, expected %v", err, tc.want)
			}
		})
	}
}
