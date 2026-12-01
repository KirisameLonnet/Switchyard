//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/linuxroute"
)

var ErrRoutedLease = errors.New("OpenWrt route lease requires committed named RPDB rules and a verified native path")
var ErrRoutedReply = errors.New("OpenWrt route lease has no exact direct unmarked reply path")

type RoutedPathSections struct {
	Lookup   string `json:"lookup"`
	Terminal string `json:"terminal"`
	Route    string `json:"route"`
}

type RoutedReplyPrefixes struct {
	IPv4 netip.Prefix `json:"ipv4,omitzero"`
	IPv6 netip.Prefix `json:"ipv6,omitzero"`
}

type RoutedLease struct {
	Forward       domain.OpenWrtForwardLease `json:"forward"`
	EgressNetwork string                     `json:"egressNetwork"`
	IPv4          *RoutedPathSections        `json:"ipv4,omitempty"`
	IPv6          *RoutedPathSections        `json:"ipv6,omitempty"`
	Native        linuxroute.Lease           `json:"native"`
	Reply         *RoutedReplyPrefixes       `json:"reply,omitempty"`
}

type RoutedLeaseObservation struct {
	SchemaVersion string                 `json:"schemaVersion"`
	Lease         RoutedLease            `json:"lease"`
	Forward       FW4ForwardObservation  `json:"forward"`
	Egress        NetworkInterface       `json:"egress"`
	Path          linuxroute.Observation `json:"path"`
	PathDigest    string                 `json:"pathSha256"`
	RoutingDigest string                 `json:"routingSha256"`
	ReplyDigest   string                 `json:"replySha256,omitempty"`
}

// ObserveRoutedLease checks the explicitly named UCI rules against the actual
// RPDB and native path. It grants no permission and changes no native state.
func ObserveRoutedLease(ctx context.Context, lease RoutedLease) (RoutedLeaseObservation, error) {
	var empty RoutedLeaseObservation
	if ctx == nil || !lease.Forward.Valid() || !validUCISectionName(lease.EgressNetwork) || lease.EgressNetwork == lease.Forward.NetworkInterface ||
		lease.Native.WireGuard != nil || len(lease.Native.Packets) < 1 || len(lease.Native.Packets) > 2 {
		return empty, ErrRoutedLease
	}
	var root unix.Stat_t
	if unix.Stat("/proc/1/ns/net", &root) != nil || uint64(root.Dev) != lease.Native.Device || root.Ino != lease.Native.Inode {
		return empty, ErrRoutedLease
	}
	families := map[string]*RoutedPathSections{}
	gateways := map[string]netip.Addr{}
	for _, p := range lease.Native.Packets {
		family, sections := "rule", lease.IPv4
		if p.Source.Is6() {
			family, sections = "rule6", lease.IPv6
		}
		if sections == nil || families[family] != nil || !validUCISectionName(sections.Lookup) ||
			!validUCISectionName(sections.Terminal) || !validUCISectionName(sections.Route) {
			return empty, ErrRoutedLease
		}
		families[family] = sections
		gateways[family] = p.Gateway
	}
	if (lease.IPv4 != nil) != (families["rule"] != nil) || (lease.IPv6 != nil) != (families["rule6"] != nil) {
		return empty, ErrRoutedLease
	}
	readSection := func(name string) ([]byte, error) {
		query, err := json.Marshal(map[string]string{"config": "network", "section": name})
		if err != nil {
			return nil, ErrRoutedLease
		}
		return nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", string(query))
	}
	readDeclarations := func() (map[string]string, error) {
		rows := make(map[string]string, len(families)*3)
		for family, sections := range families {
			for _, candidate := range []struct {
				name     string
				terminal bool
			}{{sections.Lookup, false}, {sections.Terminal, true}} {
				if _, duplicate := rows[candidate.name]; duplicate {
					return nil, ErrRoutedLease
				}
				raw, err := readSection(candidate.name)
				if err != nil || !matchesRoutedUCIRule(raw, candidate.name, family, lease.Native, candidate.terminal) {
					return nil, fmt.Errorf("%w: UCI rule %s", errors.Join(ErrRoutedLease, err), candidate.name)
				}
				rows[candidate.name] = observationDigest(raw)
			}
			if _, duplicate := rows[sections.Route]; duplicate {
				return nil, ErrRoutedLease
			}
			raw, err := readSection(sections.Route)
			if err != nil || !matchesRoutedUCIDefault(raw, sections.Route, family, lease.EgressNetwork, lease.Native.Table, gateways[family]) {
				return nil, fmt.Errorf("%w: UCI route %s", errors.Join(ErrRoutedLease, err), sections.Route)
			}
			rows[sections.Route] = observationDigest(raw)
		}
		return rows, nil
	}
	var path linuxroute.Observation
	var after FW4ForwardObservation
	var egress NetworkInterface
	var declarations map[string]string
	var replyDigest string
	err := inventory.ObserveStableLocalRouting(ctx, func() error {
		before, err := ObserveFW4ForwardLease(ctx, lease.Forward)
		if err != nil || before.Network.L3Device != lease.Native.Ingress {
			return errors.Join(ErrRoutedLease, err)
		}
		egress = availableLeaseInterface(before.Native, lease.EgressNetwork)
		if egress.L3Device == "" || egress.L3Device != lease.Native.Egress {
			return ErrRoutedLease
		}
		declarations, err = readDeclarations()
		if err != nil {
			return err
		}
		path, err = linuxroute.InspectNetifd(ctx, lease.Native)
		if err != nil {
			return err
		}
		if lease.Reply != nil {
			replyDigest, err = inspectRoutedReply(ctx, lease)
			if err != nil {
				return errors.Join(ErrRoutedReply, err)
			}
		}
		verified, err := readDeclarations()
		if err != nil || !reflect.DeepEqual(declarations, verified) {
			return fmt.Errorf("OpenWrt route declarations: %w", errors.Join(ErrChanged, err))
		}
		after, err = ObserveFW4ForwardLease(ctx, lease.Forward)
		if err != nil || !reflect.DeepEqual(before, after) {
			return fmt.Errorf("OpenWrt route fw4 lease: %w", errors.Join(ErrChanged, err))
		}
		return nil
	})
	if err != nil {
		return empty, err
	}
	witness, err := json.Marshal(struct {
		Lease        RoutedLease
		Forward      FW4ForwardObservation
		Egress       NetworkInterface
		Declarations map[string]string
		Path         linuxroute.Observation
		ReplyDigest  string `json:",omitempty"`
	}{lease, after, egress, declarations, path, replyDigest})
	if err != nil {
		return empty, ErrRoutedLease
	}
	// The installation replaces the fw4 definitions. Keep a separate witness
	// for the route and RPDB state that must survive that change.
	routing, err := json.Marshal(struct {
		Lease        RoutedLease
		Ingress      NetworkInterface
		Egress       NetworkInterface
		Declarations map[string]string
		Path         linuxroute.Observation
		ReplyDigest  string `json:",omitempty"`
	}{lease, after.Network, egress, declarations, path, replyDigest})
	if err != nil {
		return empty, ErrRoutedLease
	}
	return RoutedLeaseObservation{SchemaVersion: "switchyard.openwrt-routed-lease-observation.v1", Lease: lease, Forward: after, Egress: egress,
		Path: path, PathDigest: observationDigest(witness), RoutingDigest: observationDigest(routing), ReplyDigest: replyDigest}, nil
}

func inspectRoutedReply(ctx context.Context, lease RoutedLease) (string, error) {
	if lease.Reply.IPv4.IsValid() != (lease.IPv4 != nil) || lease.Reply.IPv6.IsValid() != (lease.IPv6 != nil) {
		return "", ErrRoutedReply
	}
	// The shared verifier uses each exact forward tuple in reverse and requires
	// the declared route to be directly attached to the original ingress.
	var program domain.LinuxRoutedProgram
	proof := domain.LinuxReturnProgram{Table: unix.RT_TABLE_MAIN}
	for _, packet := range lease.Native.Packets {
		if packet.DestinationLast.IsValid() {
			return "", ErrRoutedReply
		}
		prefix := lease.Reply.IPv4
		if packet.Source.Is6() {
			prefix = lease.Reply.IPv6
		}
		proof.Prefixes = append(proof.Prefixes, prefix)
		program.Routes = append(program.Routes, domain.LinuxRouteSelection{
			Source: packet.Source, Destination: packet.Destination, Ingress: lease.Native.Ingress, Egress: lease.Native.Egress,
		})
	}
	return linuxroute.InspectReturnProgram(ctx, program, proof, lease.Native.Device, lease.Native.Inode)
}

func validUCISectionName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

func matchesRoutedUCIRule(raw []byte, name, family string, lease linuxroute.Lease, terminal bool) bool {
	var reply struct {
		Values struct {
			Anonymous   *bool  `json:".anonymous"`
			Name        string `json:".name"`
			SectionType string `json:".type"`
			Priority    string `json:"priority"`
			Mark        string `json:"mark"`
			Lookup      string `json:"lookup"`
			Action      string `json:"action"`
			Disabled    string `json:"disabled"`
		} `json:"values"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil {
		return false
	}
	row := reply.Values
	if row.Anonymous == nil || *row.Anonymous || row.Name != name || row.SectionType != family ||
		row.Disabled != "" && row.Disabled != "0" {
		return false
	}
	mark, mask, ok := strings.Cut(row.Mark, "/")
	if !ok || strings.Contains(row.Mark, "_") {
		return false
	}
	value, e1 := strconv.ParseUint(mark, 0, 32)
	bits, e2 := strconv.ParseUint(mask, 0, 32)
	if e1 != nil || e2 != nil || uint32(value) != lease.Mark || uint32(bits) != lease.Mask {
		return false
	}
	if terminal {
		return row.Priority == strconv.FormatUint(uint64(lease.TerminalPriority), 10) && row.Lookup == "" &&
			(row.Action == "unreachable" || row.Action == "prohibit")
	}
	return row.Priority == strconv.FormatUint(uint64(lease.LookupPriority), 10) && row.Lookup == strconv.FormatUint(uint64(lease.Table), 10) && row.Action == ""
}

func matchesRoutedUCIDefault(raw []byte, name, family, egress string, table uint32, gateway netip.Addr) bool {
	var reply struct {
		Values struct {
			Anonymous *bool  `json:".anonymous"`
			Name      string `json:".name"`
			Type      string `json:".type"`
			Interface string `json:"interface"`
			Target    string `json:"target"`
			Gateway   string `json:"gateway"`
			Table     string `json:"table"`
		} `json:"values"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil {
		return false
	}
	row := reply.Values
	wantType, target := "route", "0.0.0.0/0"
	if family == "rule6" {
		wantType, target = "route6", "::/0"
	}
	return row.Anonymous != nil && !*row.Anonymous &&
		row.Name == name && row.Type == wantType && row.Interface == egress && row.Target == target &&
		row.Table == strconv.FormatUint(uint64(table), 10) && gateway.IsValid() && row.Gateway == gateway.String()
}
