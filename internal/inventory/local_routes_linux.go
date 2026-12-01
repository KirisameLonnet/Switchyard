package inventory

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sort"
	"syscall"
	"time"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	maxRouteDatagram = 64 << 10
	maxRouteBytes    = 4 << 20
	maxRouteMessages = 8192
	routeTimeout     = 5 * time.Second
)

var (
	ErrLocalRoutesPermission = errors.New("local route observation permission denied")
	ErrLocalRoutesUnknown    = errors.New("local route observation unavailable or invalid")
)

// LocalRoute is an untrusted partial kernel observation, not a stable resource,
// reachability, ownership, authorization or proof of safe installation.
// Zero output index and an invalid gateway mean absent attributes, not proof
// that an egress or gateway does not exist. Unsupported means other semantics
// were present and callers must not interpret this as a complete route.
type LocalRoute struct {
	Family        string
	Destination   netip.Prefix
	Table         uint32
	Type          uint8
	Protocol      uint8
	Scope         uint8
	OutputIfIndex uint32
	Gateway       netip.Addr
	Metric        *uint32
	Unsupported   bool
}

// LocalRoutes is a single non-atomic dump in the executing thread's network
// namespace. Complete is always false: even a clean terminal message cannot
// prove an atomic snapshot, authenticity, freshness or authorization.
type LocalRoutes struct {
	Routes   []LocalRoute
	Complete bool
}

// ObserveLocalRoutes only sends RTM_GETROUTE. It queries the executing OS
// thread's current network namespace when the socket is created, which may be
// the host's: callers must
// authorize that access. The function does not itself create an isolated
// namespace; only the dedicated integration test script does so. It never
// emits route content to logs or changes configuration. Returned addresses are
// sensitive observations and callers must restrict access. It bounds each
// datagram, total bytes, message count and time; cancellation is checked during
// short poll intervals. A future setns caller must lock its OS thread and
// verify the namespace identity before calling; this function accepts and
// verifies no namespace scope or tenant and provides no authorization proof.
func ObserveLocalRoutes(ctx context.Context) (LocalRoutes, error) {
	if ctx == nil {
		return LocalRoutes{}, ErrLocalRoutesUnknown
	}
	if err := ctx.Err(); err != nil {
		return LocalRoutes{}, err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return LocalRoutes{}, routeErr(err)
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return LocalRoutes{}, routeErr(err)
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return LocalRoutes{}, routeErr(err)
	}
	local, ok := addr.(*unix.SockaddrNetlink)
	if !ok || local.Pid == 0 {
		return LocalRoutes{}, ErrLocalRoutesUnknown
	}
	payload, err := (&rtnetlink.RouteMessage{Family: unix.AF_UNSPEC}).MarshalBinary()
	if err != nil {
		return LocalRoutes{}, ErrLocalRoutesUnknown
	}
	request := netlink.Message{Header: netlink.Header{Length: uint32(unix.NLMSG_HDRLEN + len(payload)), Type: netlink.HeaderType(unix.RTM_GETROUTE), Flags: netlink.Request | netlink.Dump, Sequence: 1, PID: local.Pid}, Data: payload}
	data, err := request.MarshalBinary()
	if err != nil {
		return LocalRoutes{}, ErrLocalRoutesUnknown
	}
	if err = unix.Sendto(fd, data, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return LocalRoutes{}, routeErr(err)
	}
	deadline := time.Now().Add(routeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	state := routeDump{sequence: request.Header.Sequence, pid: local.Pid, routes: make([]LocalRoute, 0)}
	buf := make([]byte, maxRouteDatagram)
	for {
		if err := ctx.Err(); err != nil {
			return LocalRoutes{}, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if err := ctx.Err(); err != nil {
				return LocalRoutes{}, err
			}
			return LocalRoutes{}, ErrLocalRoutesUnknown
		}
		wait := 100 * time.Millisecond
		if remaining < wait {
			wait = remaining
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err := unix.Poll(poll, int((wait+time.Millisecond-1)/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return LocalRoutes{}, routeErr(err)
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return LocalRoutes{}, ErrLocalRoutesUnknown
		}
		if poll[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, _, flags, source, err := unix.Recvmsg(fd, buf, nil, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return LocalRoutes{}, routeErr(err)
		}
		done, err := consumeRouteDatagram(&state, buf[:n], flags, source)
		if err != nil {
			return LocalRoutes{}, err
		}
		if done {
			if err := ctx.Err(); err != nil {
				return LocalRoutes{}, err
			}
			sortRoutes(state.routes)
			return LocalRoutes{Routes: state.routes, Complete: false}, nil
		}
	}
}

func consumeRouteDatagram(state *routeDump, data []byte, flags int, source unix.Sockaddr) (bool, error) {
	sender, ok := source.(*unix.SockaddrNetlink)
	if state == nil || !ok || sender == nil || sender.Family != unix.AF_NETLINK || sender.Pid != 0 || sender.Groups != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(data) == 0 {
		return false, ErrLocalRoutesUnknown
	}
	return state.addDatagram(data)
}

func routeErr(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return ErrLocalRoutesPermission
	}
	return ErrLocalRoutesUnknown
}

type routeDump struct {
	sequence, pid uint32
	count, total  int
	routes        []LocalRoute
	done          bool
}

func (d *routeDump) addDatagram(data []byte) (bool, error) {
	if d.done || len(data) > maxRouteDatagram || len(data) > maxRouteBytes-d.total {
		return false, ErrLocalRoutesUnknown
	}
	d.total += len(data)
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil || len(messages) == 0 {
		return false, ErrLocalRoutesUnknown
	}
	consumed := 0
	for _, message := range messages {
		consumed += (int(message.Header.Len) + 3) &^ 3
		d.count++
		if d.count > maxRouteMessages || message.Header.Seq != d.sequence || message.Header.Pid != d.pid || d.done || message.Header.Flags & ^uint16(unix.NLM_F_MULTI) != 0 {
			return false, ErrLocalRoutesUnknown
		}
		switch message.Header.Type {
		case unix.NLMSG_DONE:
			if message.Header.Flags&unix.NLM_F_MULTI == 0 || (len(message.Data) != 0 && len(message.Data) != 4) {
				return false, ErrLocalRoutesUnknown
			}
			if len(message.Data) == 4 && binary.NativeEndian.Uint32(message.Data) != 0 {
				code := int32(binary.NativeEndian.Uint32(message.Data))
				if code < 0 {
					return false, routeErr(syscall.Errno(-code))
				}
				return false, ErrLocalRoutesUnknown
			}
			d.done = true
		case unix.NLMSG_ERROR:
			if len(message.Data) >= 4 {
				errno := int32(binary.NativeEndian.Uint32(message.Data))
				if errno < 0 {
					return false, routeErr(syscall.Errno(-errno))
				}
			}
			return false, ErrLocalRoutesUnknown
		case unix.RTM_NEWROUTE:
			if message.Header.Flags&unix.NLM_F_MULTI == 0 {
				return false, ErrLocalRoutesUnknown
			}
			route, err := decodeLocalRoute(message.Data)
			if err != nil {
				return false, ErrLocalRoutesUnknown
			}
			d.routes = append(d.routes, route)
		default:
			return false, ErrLocalRoutesUnknown
		}
	}
	if consumed != len(data) {
		return false, ErrLocalRoutesUnknown
	}
	return d.done, nil
}

func decodeLocalRoute(data []byte) (LocalRoute, error) {
	if len(data) < unix.SizeofRtMsg || len(data) > maxRouteDatagram {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	var message rtnetlink.RouteMessage
	// Check attributes before the library decoder, which otherwise silently
	// discards attributes it does not implement.
	attrs, err := parseLinuxAttributes(data[unix.SizeofRtMsg:])
	if err != nil {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	seen := map[uint16]bool{}
	unsupported := false
	var accepted []netlink.Attribute
	for _, attr := range attrs {
		typ := attr.Type & ^(netlink.Nested | netlink.NetByteOrder)
		if seen[typ] {
			return LocalRoute{}, ErrLocalRoutesUnknown
		}
		seen[typ] = true
		if attr.Type != typ {
			unsupported = true
		}
		switch typ {
		case unix.RTA_DST, unix.RTA_GATEWAY:
			if len(attr.Data) != 4 && len(attr.Data) != 16 {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
			accepted = append(accepted, attr)
		case unix.RTA_OIF, unix.RTA_PRIORITY, unix.RTA_TABLE:
			if len(attr.Data) != 4 {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
			accepted = append(accepted, attr)
		case unix.RTA_PREF:
			if data[0] != unix.AF_INET6 || !validRouterPreference(attr) {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
		case unix.RTA_PREFSRC:
			// Preferred source affects locally originated traffic. RTA_SRC
			// and a nonzero source prefix are still unsupported selectors.
			if !preferredSource(data[0], attr).IsValid() {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
		case unix.RTA_CACHEINFO:
			if attr.Type != typ || len(attr.Data) != 32 {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
			// An expiring route or a kernel-reported route error cannot
			// establish a stable table selection.
			if binary.NativeEndian.Uint32(attr.Data[8:12]) != 0 || binary.NativeEndian.Uint32(attr.Data[12:16]) != 0 {
				unsupported = true
			}
		default:
			unsupported = true
		}
	}
	filtered, err := netlink.MarshalAttributes(accepted)
	if err != nil {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	safeData := append(append([]byte(nil), data[:unix.SizeofRtMsg]...), filtered...)
	if err = message.UnmarshalBinary(safeData); err != nil {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	var family string
	var bits int
	switch message.Family {
	case unix.AF_INET:
		family, bits = "ipv4", 32
	case unix.AF_INET6:
		family, bits = "ipv6", 128
	default:
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	if int(message.DstLength) > bits {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	destination := netip.IPv4Unspecified()
	if bits == 128 {
		destination = netip.IPv6Unspecified()
	}
	if seen[unix.RTA_DST] {
		var ok bool
		destination, ok = netip.AddrFromSlice(message.Attributes.Dst)
		if !ok || destination.Is4In6() || destination.BitLen() != bits {
			return LocalRoute{}, ErrLocalRoutesUnknown
		}
	} else if message.DstLength != 0 {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	var gateway netip.Addr
	if seen[unix.RTA_GATEWAY] {
		var ok bool
		gateway, ok = netip.AddrFromSlice(message.Attributes.Gateway)
		if !ok || gateway.Is4In6() || gateway.BitLen() != bits {
			return LocalRoute{}, ErrLocalRoutesUnknown
		}
	}
	table := uint32(message.Table)
	if seen[unix.RTA_TABLE] {
		// The kernel sets the one-byte header to RT_TABLE_COMPAT for
		// table IDs above 255. RTA_TABLE carries the exact 32-bit ID.
		extended := table == unix.RT_TABLE_COMPAT && message.Attributes.Table > 255
		if table != 0 && table != message.Attributes.Table && !extended {
			unsupported = true
		}
		table = message.Attributes.Table
	}
	var metric *uint32
	if seen[unix.RTA_PRIORITY] {
		v := message.Attributes.Priority
		metric = &v
	}
	if message.SrcLength != 0 || message.Tos != 0 || message.Flags != 0 || (message.Type != unix.RTN_UNICAST && message.Type != unix.RTN_BLACKHOLE && message.Type != unix.RTN_UNREACHABLE && message.Type != unix.RTN_PROHIBIT) {
		unsupported = true
	}
	prefix := netip.PrefixFrom(destination, int(message.DstLength))
	if prefix != prefix.Masked() || table == 0 || (seen[unix.RTA_OIF] && message.Attributes.OutIface == 0) || (message.Type == unix.RTN_UNICAST && message.Attributes.OutIface == 0) || (gateway.IsValid() && gateway.IsUnspecified()) {
		unsupported = true
	}
	return LocalRoute{Family: family, Destination: prefix.Masked(), Table: table, Type: message.Type, Protocol: message.Protocol, Scope: message.Scope, OutputIfIndex: message.Attributes.OutIface, Gateway: gateway, Metric: metric, Unsupported: unsupported}, nil
}

func sortRoutes(routes []LocalRoute) {
	sort.SliceStable(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.Table != b.Table {
			return a.Table < b.Table
		}
		if a.Destination != b.Destination {
			return a.Destination.String() < b.Destination.String()
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		if a.OutputIfIndex != b.OutputIfIndex {
			return a.OutputIfIndex < b.OutputIfIndex
		}
		if a.Gateway != b.Gateway {
			return a.Gateway.Compare(b.Gateway) < 0
		}
		if (a.Metric == nil) != (b.Metric == nil) {
			return a.Metric == nil
		}
		if a.Metric != nil && *a.Metric != *b.Metric {
			return *a.Metric < *b.Metric
		}
		return !a.Unsupported && b.Unsupported
	})
}
