package offline

import (
	"fmt"
	"net/netip"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow/pf"
	"switchyard/internal/takeoverbundle"
)

// Snapshot is the node state one export bundle proves.
type Snapshot struct {
	Rules  []Rule
	Tables map[uint32][]Route
	NFT    []byte
	Role   string
	// PF is set instead of the Linux fields for an OPNsense (FreeBSD/PF) bundle.
	PF *pf.Snapshot
}

// Probe is one forwarded flow, as in the live probe: Device is the ingress.
type Probe struct {
	Device      string
	Source      netip.Addr
	Destination netip.Addr
}

// EgressResolver names the published egress a native device implements.
type EgressResolver func(nativeName string) (string, bool)

// FromBundle builds a snapshot from the files the Linux-style export scripts
// write: ip/rule4.txt, ip/route4-all.txt and nft/ruleset.json. A bundle without
// them is replayed as PF evidence when it carries pf/rules.txt (an OPNsense
// export, see pf.go); any other bundle cannot be observed offline and returns an
// error.
func FromBundle(b *takeoverbundle.Bundle) (*Snapshot, error) {
	if _, linux := b.Text("ip/rule4.txt"); !linux {
		if _, isPF := b.Text("pf/rules.txt"); isPF {
			snapshot, err := pfFromBundle(b)
			if err != nil {
				return nil, err
			}
			return &Snapshot{PF: snapshot, Role: b.Role()}, nil
		}
	}
	rules, ok := b.Text("ip/rule4.txt")
	if !ok {
		return nil, fmt.Errorf("%w: bundle role %q has no ip/rule4.txt; only Linux-style exports can be replayed offline", ErrOffline, b.Role())
	}
	routes, ok := b.Text("ip/route4-all.txt")
	if !ok {
		return nil, fmt.Errorf("%w: bundle has no ip/route4-all.txt", ErrOffline)
	}
	parsedRules, err := ParseRules(rules)
	if err != nil {
		return nil, err
	}
	parsedRoutes, err := ParseRoutes(routes)
	if err != nil {
		return nil, err
	}
	return &Snapshot{Rules: parsedRules, Tables: parsedRoutes, NFT: b.Files["nft/ruleset.json"], Role: b.Role()}, nil
}

// Observe replays the node's decision for one flow. The mark comes from the
// exported nft ruleset and the egress from the exported rules and tables, the
// same two facts the live probe reads. A missing or unprovable fact is an error.
func (s *Snapshot) Observe(probe Probe, resolve EgressResolver) (domain.ShadowActualEgress, error) {
	if s == nil || resolve == nil || probe.Device == "" || !probe.Source.Is4() || !probe.Destination.Is4() {
		return domain.ShadowActualEgress{}, ErrOffline
	}
	if s.PF != nil {
		return s.observePF(probe, resolve)
	}
	if len(s.NFT) == 0 {
		return domain.ShadowActualEgress{}, fmt.Errorf("%w: bundle has no nft/ruleset.json, the mark cannot be proven", ErrOffline)
	}
	mark, err := MarkForDevice(s.NFT, probe.Device)
	if err != nil {
		return domain.ShadowActualEgress{}, err
	}
	dev, table, err := s.selectEgress(probe, mark)
	if err != nil {
		return domain.ShadowActualEgress{}, err
	}
	egressID, ok := resolve(dev)
	if !ok || egressID == "" {
		return domain.ShadowActualEgress{}, fmt.Errorf("%w: %s names no published egress", ErrOffline, dev)
	}
	return domain.ShadowActualEgress{EgressID: egressID, NativeName: dev, Table: table, Mark: mark,
		Probe: "offline-bundle:nft-mark+rule-route"}, nil
}

func (s *Snapshot) selectEgress(probe Probe, mark uint32) (string, uint32, error) {
	for _, rule := range s.Rules {
		if !rule.matches(probe, mark) {
			continue
		}
		if rule.Unsupported != "" {
			// The modelled selectors all agree, so the rule may match; one it
			// cannot evaluate is never skipped over.
			return "", 0, fmt.Errorf("%w: rule %d uses %q which the offline replay does not model", ErrOffline, rule.Pref, rule.Unsupported)
		}
		switch rule.Action {
		case "unreachable", "blackhole", "prohibit":
			return "", 0, fmt.Errorf("%w: rule %d answers %s", ErrOffline, rule.Pref, rule.Action)
		}
		minPrefix := 0
		if rule.SuppressLen >= 0 {
			minPrefix = rule.SuppressLen + 1
		}
		route, found := lookup(s.Tables[rule.Table], probe.Destination, minPrefix)
		if !found || route.Kind == "throw" {
			continue
		}
		switch route.Kind {
		case "unicast":
		case "blackhole", "unreachable", "prohibit":
			return "", 0, fmt.Errorf("%w: table %d answers %s for %s", ErrOffline, rule.Table, route.Kind, probe.Destination)
		default:
			return "", 0, fmt.Errorf("%w: table %d route kind %s is not a forwarding egress", ErrOffline, rule.Table, route.Kind)
		}
		devices := distinct(route.Devs)
		switch len(devices) {
		case 0:
			return "", 0, fmt.Errorf("%w: route for %s in table %d names no device", ErrOffline, probe.Destination, rule.Table)
		case 1:
			return devices[0], rule.Table, nil
		}
		return "", 0, fmt.Errorf("%w: multipath route for %s in table %d spans %v", ErrOffline, probe.Destination, rule.Table, devices)
	}
	return "", 0, fmt.Errorf("%w: no rule selected a route for %s", ErrOffline, probe.Destination)
}

func distinct(devices []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, dev := range devices {
		if !seen[dev] {
			seen[dev] = true
			out = append(out, dev)
		}
	}
	return out
}

// matches evaluates the modelled selectors. A forwarded flow has no output
// interface at lookup time, so rules naming an oif never match it.
func (r Rule) matches(probe Probe, mark uint32) bool {
	if r.From.IsValid() && !r.From.Contains(probe.Source) {
		return false
	}
	if r.To.IsValid() && !r.To.Contains(probe.Destination) {
		return false
	}
	if r.Oif != "" {
		return false
	}
	if r.Iif != "" && r.Iif != probe.Device {
		return false
	}
	if r.HasMark && mark&r.Mask != r.Mark&r.Mask {
		return false
	}
	return true
}
