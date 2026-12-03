//go:build linux

package openwrt

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

// EnrollmentRouteReservation names an existing route slot. The agent
// still verifies its current kernel and firewall state before using it.
type EnrollmentRouteReservation struct {
	ID, Network                         string
	Gateway                             netip.Addr
	Mark, Mask, Table, Lookup, Terminal uint32
	Sections                            domain.OpenWrtPathSections
}

func ReadEnrollmentIPv6Neighbors(ctx context.Context, device string) ([]inventory.ClientEvidence, error) {
	raw, err := nativeQuery(ctx, "/sbin/ip", "-6", "-j", "neigh", "show", "dev", device)
	if err != nil {
		return nil, err
	}
	return inventory.ParseLinuxClientNDP(raw, device)
}

// ReadEnrollmentReservations recognizes the native Switchyard namespaces for
// a neutral firewall attachment and explicitly declared route slots.
func ReadEnrollmentReservations(ctx context.Context) (string, []EnrollmentRouteReservation, error) {
	firewall, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"firewall","type":"include"}`)
	if err != nil {
		return "", nil, err
	}
	network, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"network"}`)
	if err != nil {
		return "", nil, err
	}
	return parseEnrollmentReservations(firewall, network)
}

type enrollmentUCISection struct {
	Name      string `json:".name"`
	Type      string `json:".type"`
	Anonymous *bool  `json:".anonymous"`
	Mark      string `json:"mark"`
	Priority  string `json:"priority"`
	Lookup    string `json:"lookup"`
	Action    string `json:"action"`
	Disabled  string `json:"disabled"`
	Network   string `json:"interface"`
	Target    string `json:"target"`
	Gateway   string `json:"gateway"`
	Table     string `json:"table"`
}

func parseEnrollmentReservations(firewall, network []byte) (string, []EnrollmentRouteReservation, error) {
	var includes, routes struct {
		Values map[string]enrollmentUCISection `json:"values"`
	}
	if json.Unmarshal(firewall, &includes) != nil || json.Unmarshal(network, &routes) != nil ||
		len(includes.Values) > 4096 || len(routes.Values) > 4096 {
		return "", nil, ErrRoutedLease
	}
	attachment := ""
	for name, row := range includes.Values {
		base, owned := strings.CutPrefix(name, "swy_")
		id, definitions := strings.CutSuffix(base, "_defs")
		if !owned || !definitions {
			continue
		}
		if attachment != "" || !(domain.OpenWrtForwardLease{LeaseID: id, NetworkInterface: "scope"}).Valid() ||
			!row.named(name, "include") || !includes.Values["swy_"+id+"_forward"].named("swy_"+id+"_forward", "include") ||
			!includes.Values["swy_"+id+"_pre"].named("swy_"+id+"_pre", "include") {
			return "", nil, ErrFW4Lease
		}
		attachment = id
	}
	if attachment == "" {
		return "", nil, ErrFW4Lease
	}
	ids := map[string]bool{}
	for name := range routes.Values {
		base, owned := strings.CutPrefix(name, "swy_policy_")
		if !owned {
			continue
		}
		var id string
		found := true
		if suffix, ok := strings.CutSuffix(base, "_lookup"); ok {
			id, found = suffix, true
		} else if suffix, ok := strings.CutSuffix(base, "_terminal"); ok {
			id, found = suffix, true
		} else if suffix, ok := strings.CutSuffix(base, "_route"); ok {
			id, found = suffix, true
		} else {
			found = false
		}
		if !found || !validUCISectionName(id) {
			return "", nil, ErrRoutedLease
		}
		ids[id] = true
	}
	if len(ids) == 0 || len(ids) > domain.MaxLinuxRoutedEgresses {
		return "", nil, ErrRoutedLease
	}
	result := make([]EnrollmentRouteReservation, 0, len(ids))
	for id := range ids {
		prefix := "swy_policy_" + id
		sections := domain.OpenWrtPathSections{Lookup: prefix + "_lookup", Terminal: prefix + "_terminal", Route: prefix + "_route"}
		lookup, terminal, route := routes.Values[sections.Lookup], routes.Values[sections.Terminal], routes.Values[sections.Route]
		markText, maskText, found := strings.Cut(lookup.Mark, "/")
		mark, e1 := strconv.ParseUint(markText, 0, 32)
		mask, e2 := strconv.ParseUint(maskText, 0, 32)
		table, e3 := strconv.ParseUint(lookup.Lookup, 10, 32)
		priority, e4 := strconv.ParseUint(lookup.Priority, 10, 32)
		stop, e5 := strconv.ParseUint(terminal.Priority, 10, 32)
		gateway, e6 := netip.ParseAddr(route.Gateway)
		ruleType, routeType, target := "rule", "route", "0.0.0.0/0"
		if gateway.Is6() {
			ruleType, routeType, target = "rule6", "route6", "::/0"
		}
		if !found || e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil ||
			!lookup.named(sections.Lookup, ruleType) || !terminal.named(sections.Terminal, ruleType) || !route.named(sections.Route, routeType) ||
			mark == 0 || mask == 0 || mark&mask != mark || terminal.Mark != lookup.Mark || priority == 0 || stop <= priority ||
			table < 256 || route.Table != lookup.Lookup || route.Target != target || !validUCISectionName(route.Network) ||
			lookup.Action != "" || terminal.Lookup != "" || terminal.Action != "unreachable" && terminal.Action != "prohibit" ||
			!gateway.IsGlobalUnicast() || gateway.Is4In6() || gateway.Zone() != "" {
			return "", nil, ErrRoutedLease
		}
		result = append(result, EnrollmentRouteReservation{ID: id, Network: route.Network, Gateway: gateway, Sections: sections,
			Mark: uint32(mark), Mask: uint32(mask), Table: uint32(table), Lookup: uint32(priority), Terminal: uint32(stop)})
	}
	slices.SortFunc(result, func(a, b EnrollmentRouteReservation) int { return strings.Compare(a.ID, b.ID) })
	return attachment, result, nil
}

func (r enrollmentUCISection) named(name, kind string) bool {
	return r.Name == name && r.Type == kind && r.Anonymous != nil && !*r.Anonymous && (r.Disabled == "" || r.Disabled == "0")
}
