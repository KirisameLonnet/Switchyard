//go:build linux

package linuxroute

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"os/exec"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/jsimonetti/rtnetlink"
	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

const wireGuardTool = "/usr/bin/wg"
const wireGuardOutputLimit = 256 << 10

var ErrWireGuardPeer = errors.New("WireGuard native peer or allowed destinations could not be verified")
var ErrWireGuardPeerOverlap = errors.New("WireGuard destination overlaps another native peer")

type WireGuardProbe struct {
	Device       uint64         `json:"namespaceDevice"`
	Inode        uint64         `json:"namespaceInode"`
	Interface    string         `json:"interface"`
	PeerDigest   string         `json:"peerPublicKeySha256"`
	Destinations []netip.Prefix `json:"destinations"`
	ranges       []wireGuardAddressRange
}

type wireGuardAddressRange struct{ first, last netip.Addr }

type WireGuardObservation struct {
	Interface   string         `json:"interface"`
	InterfaceID uint32         `json:"interfaceIndex"`
	MTU         uint32         `json:"mtu"`
	LocalDigest string         `json:"localPublicKeySha256"`
	PeerDigest  string         `json:"peerPublicKeySha256"`
	Endpoint    netip.AddrPort `json:"endpoint"`
	Allowed     []netip.Prefix `json:"allowedIps"`
}

type wireGuardObservationKey struct{ device, peer string }

func observeProgramWireGuard(ctx context.Context, routes []domain.LinuxRouteSelection) (map[wireGuardObservationKey]WireGuardObservation, error) {
	type requested struct {
		local        domain.LinuxWireGuardPeer
		destinations map[netip.Prefix]bool
		ranges       map[wireGuardAddressRange]bool
	}
	peers := make(map[wireGuardObservationKey]requested)
	for _, route := range routes {
		tunnel := route.WireGuard
		if tunnel == nil {
			continue
		}
		if !tunnel.Valid() || tunnel.Local.Interface != route.Egress || route.Gateway.IsValid() ||
			!domain.ValidLinuxUnicastRange(route.Destination, route.LastDestination()) ||
			routeHasBounds(route) && !route.WireGuardPrefix.IsValid() {
			return nil, ErrWireGuardPeer
		}
		key := wireGuardObservationKey{route.Egress, tunnel.Local.PeerKeyDigest}
		p, exists := peers[key]
		if !exists {
			p = requested{local: tunnel.Local, destinations: make(map[netip.Prefix]bool), ranges: make(map[wireGuardAddressRange]bool)}
			peers[key] = p
		} else if !reflect.DeepEqual(p.local, tunnel.Local) {
			return nil, ErrWireGuardPeer
		}
		if route.UsesDynamicNextHop() {
			p.ranges[wireGuardAddressRange{route.Destination, route.DestinationLast}] = true
		} else {
			p.destinations[netip.PrefixFrom(route.Destination, route.Destination.BitLen())] = true
		}
	}
	observed := make(map[wireGuardObservationKey]WireGuardObservation, len(peers))
	for key, p := range peers {
		probe := WireGuardProbe{Interface: key.device, PeerDigest: key.peer}
		for dst := range p.destinations {
			probe.Destinations = append(probe.Destinations, dst)
		}
		for bounds := range p.ranges {
			probe.ranges = append(probe.ranges, bounds)
		}
		actual, err := readExpectedWireGuard(ctx, probe, p.local)
		if err != nil {
			return nil, err
		}
		observed[key] = actual
	}
	return observed, nil
}

func readExpectedWireGuard(ctx context.Context, probe WireGuardProbe, peer domain.LinuxWireGuardPeer) (WireGuardObservation, error) {
	actual, err := readWireGuard(ctx, probe)
	if err != nil {
		return WireGuardObservation{}, err
	}
	if actual.LocalDigest != peer.LocalKeyDigest || actual.Endpoint != peer.Endpoint || actual.MTU != peer.MTU ||
		!slices.Equal(actual.Allowed, peer.AllowedIPs) {
		return WireGuardObservation{}, ErrWireGuardPeer
	}
	return actual, nil
}

// ObserveWireGuard reads a leased interface and the selected existing peer.
// It checks the native mapping over the entire requested CIDR and does not
// expose key material. The reciprocal peer and FIB are separate observations.
func ObserveWireGuard(ctx context.Context, probe WireGuardProbe) (WireGuardObservation, error) {
	var empty WireGuardObservation
	if ctx == nil || !validWireGuardProbe(probe) {
		return empty, ErrWireGuardPeer
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(probe.Device, probe.Inode) {
		return empty, ErrScope
	}
	before, err := readWireGuard(ctx, probe)
	if err != nil {
		return empty, err
	}
	after, err := readWireGuard(ctx, probe)
	if err != nil || !reflect.DeepEqual(before, after) {
		return empty, errors.Join(ErrDrift, err)
	}
	return after, nil
}

func validWireGuardProbe(p WireGuardProbe) bool {
	hash, err := hex.DecodeString(p.PeerDigest)
	if err != nil || len(hash) != sha256.Size || hex.EncodeToString(hash) != p.PeerDigest ||
		!validInterfaceName(p.Interface) || p.Interface == "all" || p.Interface == "interfaces" || p.Device == 0 || p.Inode == 0 ||
		len(p.Destinations) == 0 || len(p.Destinations) > 4096 {
		return false
	}
	for _, prefix := range p.Destinations {
		if !validPeerPrefix(prefix) || prefix.Bits() == 0 || !prefix.Addr().IsGlobalUnicast() {
			return false
		}
	}
	return true
}

func readWireGuard(ctx context.Context, probe WireGuardProbe) (WireGuardObservation, error) {
	var empty WireGuardObservation
	index, mtu, err := readWireGuardLink(ctx, probe.Interface)
	if err != nil {
		return empty, err
	}
	key, err := readWireGuardField(ctx, probe.Interface, "public-key")
	local, ok := wireGuardKeyDigest(strings.TrimSpace(key))
	if err != nil || !ok || local == probe.PeerDigest {
		return empty, ErrWireGuardPeer
	}
	prefixRows, err := readWireGuardField(ctx, probe.Interface, "allowed-ips")
	if err != nil {
		return empty, err
	}
	allowed, err := selectWireGuardPeer(prefixRows, probe)
	if err != nil {
		return empty, err
	}
	endpointRows, err := readWireGuardField(ctx, probe.Interface, "endpoints")
	if err != nil {
		return empty, err
	}
	endpoint, err := wireGuardEndpoint(endpointRows, probe.PeerDigest)
	if err != nil {
		return empty, err
	}
	return WireGuardObservation{Interface: probe.Interface, InterfaceID: index, MTU: mtu,
		LocalDigest: local, PeerDigest: probe.PeerDigest, Endpoint: endpoint, Allowed: allowed}, nil
}

func readWireGuardLink(ctx context.Context, name string) (uint32, uint32, error) {
	interfaces, err := inventory.ObserveLocalInterfaces(ctx)
	if err != nil {
		return 0, 0, ErrScope
	}
	index := upInterface(interfaces, name)
	if index == 0 {
		return 0, 0, ErrScope
	}
	conn, err := rtnetlink.Dial(nil)
	if err != nil {
		return 0, 0, ErrWireGuardPeer
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return 0, 0, ErrWireGuardPeer
	}
	link, err := conn.Link.Get(index)
	if err != nil || ctx.Err() != nil || link.Index != index || link.Attributes == nil ||
		link.Attributes.Name != name || link.Attributes.Info == nil || link.Attributes.Info.Kind != "wireguard" ||
		link.Flags&unix.IFF_UP == 0 || link.Attributes.MTU == 0 {
		return 0, 0, ErrWireGuardPeer
	}
	return index, link.Attributes.MTU, nil
}

func selectWireGuardPeer(raw string, probe WireGuardProbe) ([]netip.Prefix, error) {
	var allowed []netip.Prefix
	rows, err := wireGuardRows(raw)
	if err != nil {
		return nil, err
	}
	for key, value := range rows {
		// The tool prints "(none)" for peers with no configured destinations.
		if value == "(none)" {
			continue
		}
		fields := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
		if len(fields) == 0 || len(fields) > 4096 {
			return nil, ErrWireGuardPeer
		}
		for _, field := range fields {
			prefix, err := netip.ParsePrefix(field)
			if err != nil || !validPeerPrefix(prefix) {
				return nil, ErrWireGuardPeer
			}
			if key == probe.PeerDigest {
				allowed = append(allowed, prefix)
			} else if slices.ContainsFunc(probe.Destinations, prefix.Overlaps) ||
				slices.ContainsFunc(probe.ranges, func(bounds wireGuardAddressRange) bool {
					return prefix.Addr().BitLen() == bounds.first.BitLen() && prefixIntersectsRange(prefix, bounds.first, bounds.last)
				}) {
				return nil, ErrWireGuardPeerOverlap
			}
		}
	}
	for _, selected := range probe.Destinations {
		if !slices.ContainsFunc(allowed, func(prefix netip.Prefix) bool {
			return prefix.Bits() <= selected.Bits() && prefix.Contains(selected.Addr())
		}) {
			return nil, ErrWireGuardPeer
		}
	}
	for _, bounds := range probe.ranges {
		if !domain.PrefixesCoverAddressRange(allowed, bounds.first, bounds.last) {
			return nil, ErrWireGuardPeer
		}
	}
	slices.SortFunc(allowed, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(allowed), nil
}

func wireGuardEndpoint(raw, peer string) (netip.AddrPort, error) {
	rows, err := wireGuardRows(raw)
	if err != nil {
		return netip.AddrPort{}, err
	}
	endpoint, err := netip.ParseAddrPort(rows[peer])
	if err != nil || !validWireGuardEndpoint(endpoint) {
		return netip.AddrPort{}, ErrWireGuardPeer
	}
	return endpoint, nil
}

func validWireGuardEndpoint(endpoint netip.AddrPort) bool {
	return endpoint.Port() != 0 && endpoint.Addr().IsGlobalUnicast() && !endpoint.Addr().Is4In6() && endpoint.Addr().Zone() == ""
}

func wireGuardRows(raw string) (map[string]string, error) {
	rows := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		key, value, found := strings.Cut(line, "\t")
		digest, ok := wireGuardKeyDigest(key)
		value = strings.TrimSpace(value)
		if !found || !ok || value == "" || rows[digest] != "" || len(rows) >= 4096 {
			return nil, ErrWireGuardPeer
		}
		rows[digest] = value
	}
	return rows, nil
}

func validPeerPrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix == prefix.Masked() && !prefix.Addr().Is4In6() && prefix.Addr().Zone() == ""
}

func wireGuardKeyDigest(key string) (string, bool) {
	var zero [32]byte
	raw, err := base64.StdEncoding.Strict().DecodeString(key)
	if err != nil || len(raw) != len(zero) || bytes.Equal(raw, zero[:]) || base64.StdEncoding.EncodeToString(raw) != key {
		return "", false
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), true
}

type wireGuardOutput struct{ bytes.Buffer }

func (b *wireGuardOutput) Write(raw []byte) (int, error) {
	if b.Len()+len(raw) > wireGuardOutputLimit {
		return 0, ErrWireGuardPeer
	}
	return b.Buffer.Write(raw)
}

func readWireGuardField(ctx context.Context, name, field string) (string, error) {
	cmd := exec.CommandContext(ctx, wireGuardTool, "show", name, field)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	cmd.WaitDelay = time.Second
	output := new(wireGuardOutput)
	cmd.Stdout = output
	if err := cmd.Run(); err != nil {
		return "", ErrWireGuardPeer
	}
	return output.String(), nil
}
