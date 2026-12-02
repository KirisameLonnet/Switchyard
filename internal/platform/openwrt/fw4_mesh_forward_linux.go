//go:build linux

package openwrt

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

var ErrMeshForwarding = errors.New("the existing OpenWrt firewall does not provide the selected tunnel-to-exit forwarding zone")

type fw4MeshInterface struct {
	Network, Device string
}

type fw4MeshExpression struct {
	Match *struct {
		Op    string
		Left  struct{ Meta struct{ Key string } }
		Right json.RawMessage
	}
	Jump    *struct{ Target string }
	Accept  json.RawMessage
	Counter json.RawMessage
}

// VerifyFW4MeshForwarding checks the vendor's native zone handoff. The
// managed policy returns accepted packets to this firewall, so an unzoned
// tunnel must not be presented as a usable exit based on the FIB alone.
// This check does not alter either the vendor rules or the managed policy.
func VerifyFW4MeshForwarding(ctx context.Context, ingressNetwork, ingressDevice, egressNetwork, egressDevice, family string) error {
	zones, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"firewall","type":"zone"}`)
	if err != nil {
		return err
	}
	active, err := nativeQuery(ctx, "/usr/sbin/nft", "--stateless", "-j", "list", "table", "inet", "fw4")
	if err != nil {
		return err
	}
	return checkFW4MeshForwarding(zones, active, fw4MeshInterface{ingressNetwork, ingressDevice},
		fw4MeshInterface{egressNetwork, egressDevice}, family)
}

func checkFW4MeshForwarding(zones, active []byte, ingress, egress fw4MeshInterface, family string) error {
	var config struct {
		Values map[string]struct {
			Name            string
			Network, Device json.RawMessage
		}
	}
	var table fw4ChainDump
	if json.Unmarshal(zones, &config) != nil || len(config.Values) == 0 || len(config.Values) > 4096 ||
		json.Unmarshal(active, &table) != nil || len(table.Entries) == 0 {
		return ErrFW4Lease
	}
	names := func(iface fw4MeshInterface) []string {
		var found []string
		for _, zone := range config.Values {
			if validUCISectionName(zone.Name) && (fw4MeshOptionHas(zone.Network, iface.Network) || fw4MeshOptionHas(zone.Device, iface.Device)) {
				found = append(found, zone.Name)
			}
		}
		return found
	}
	src, dst := names(ingress), names(egress)
	if len(src) != 1 || len(dst) != 1 {
		return ErrMeshForwarding
	}
	from, into := "forward_"+src[0], "accept_to_"+dst[0]
	var attached, forwarded, accepted bool
	for _, entry := range table.Entries {
		rule := entry.Rule
		if rule == nil || rule.Family != "inet" || rule.Table != "fw4" ||
			rule.Chain != "forward" && rule.Chain != from && rule.Chain != into {
			continue
		}
		exprs := make([]fw4MeshExpression, len(rule.Expr))
		for i, expr := range rule.Expr {
			if json.Unmarshal(expr, &exprs[i]) != nil {
				return ErrFW4Lease
			}
		}
		if len(exprs) == 0 {
			continue
		}
		last := exprs[len(exprs)-1]
		switch rule.Chain {
		case "forward":
			attached = attached || len(exprs) == 2 && fw4MeshMatch(exprs[0], "iifname", ingress.Device) && last.Jump != nil && last.Jump.Target == from
		case from:
			dispatched := len(exprs) == 1 || len(exprs) == 2 && fw4MeshMatch(exprs[0], "nfproto", family)
			forwarded = forwarded || dispatched && last.Jump != nil && last.Jump.Target == into
		case into:
			if last.Accept != nil && len(exprs) >= 2 {
				prefix := exprs[:len(exprs)-1]
				if prefix[len(prefix)-1].Counter != nil {
					prefix = prefix[:len(prefix)-1]
				}
				if len(prefix) == 2 && fw4MeshMatch(prefix[0], "nfproto", family) {
					prefix = prefix[1:]
				}
				accepted = accepted || len(prefix) == 1 && fw4MeshMatch(prefix[0], "oifname", egress.Device)
			}
		}
	}
	if !attached || !forwarded || !accepted {
		return ErrMeshForwarding
	}
	return nil
}

func fw4MeshMatch(expr fw4MeshExpression, key, wanted string) bool {
	match := expr.Match
	if match == nil || match.Op != "==" || match.Left.Meta.Key != key {
		return false
	}
	var set struct{ Set []string }
	return fw4MeshOptionHas(match.Right, wanted) || json.Unmarshal(match.Right, &set) == nil && slices.Contains(set.Set, wanted)
}

func fw4MeshOptionHas(raw json.RawMessage, wanted string) bool {
	if wanted == "" {
		return false
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return slices.Contains(list, wanted)
	}
	var scalar string
	return json.Unmarshal(raw, &scalar) == nil && slices.Contains(strings.Fields(scalar), wanted)
}
