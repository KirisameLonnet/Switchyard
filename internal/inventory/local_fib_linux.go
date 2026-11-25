package inventory

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"syscall"
	"time"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// LocalFIBQuery is one explicitly scoped kernel lookup. Ifindexes are
// ephemeral and refer to the socket's network namespace, not stable IDs.
type LocalFIBQuery struct {
	Source, Destination netip.Addr
	Mark                uint32
	IngressIfIndex      uint32
	ExpectedTable       uint32
	ExpectedIfIndex     uint32
}

type LocalFIBStatus string

const (
	LocalFIBMatch    LocalFIBStatus = "match"
	LocalFIBMismatch LocalFIBStatus = "mismatch"
	LocalFIBUnknown  LocalFIBStatus = "unknown"
)

// LocalFIBResult describes one kernel lookup only. It proves no packet was
// marked, no stable identity, no forwarding, reverse path, ACL, reachability,
// authorization or installation safety. A zero Route when unknown is not
// evidence of absence. Its address fields are sensitive and must not be logged.
type LocalFIBResult struct {
	Status LocalFIBStatus
	Route  LocalRoute
}

// QueryLocalFIB issues only RTM_GETROUTE in the socket-creating OS thread's
// current netns, which may be the host. Callers must authorize the read; setns
// callers must lock their thread and verify its scope. No tenant, scope or
// authority is established here. The kernel lookup uses the supplied source,
// destination, mark and input ifindex; other selectors are kernel defaults.
// It is not a simulation of unspecified protocol, ports or packet headers.
func QueryLocalFIB(ctx context.Context, query LocalFIBQuery) (LocalFIBResult, error) {
	if ctx == nil || !validLocalFIBQuery(query) {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	if err := ctx.Err(); err != nil {
		return LocalFIBResult{}, err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return LocalFIBResult{}, routeErr(err)
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return LocalFIBResult{}, routeErr(err)
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return LocalFIBResult{}, routeErr(err)
	}
	local, ok := addr.(*unix.SockaddrNetlink)
	if !ok || local.Pid == 0 {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	request, err := encodeLocalFIBQuery(query, 1, local.Pid)
	if err != nil {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	if err = unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return LocalFIBResult{}, routeErr(err)
	}
	deadline := time.Now().Add(routeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	buffer := make([]byte, maxRouteDatagram)
	for {
		if err := ctx.Err(); err != nil {
			return LocalFIBResult{}, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if err := ctx.Err(); err != nil {
				return LocalFIBResult{}, err
			}
			return LocalFIBResult{}, ErrLocalRoutesUnknown
		}
		wait := 100 * time.Millisecond
		if remaining < wait {
			wait = remaining
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err = unix.Poll(poll, int((wait+time.Millisecond-1)/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return LocalFIBResult{}, routeErr(err)
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return LocalFIBResult{}, ErrLocalRoutesUnknown
		}
		if poll[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, _, flags, source, err := unix.Recvmsg(fd, buffer, nil, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return LocalFIBResult{}, routeErr(err)
		}
		result, err := decodeLocalFIBReply(buffer[:n], flags, source, 1, local.Pid, query)
		if ctx.Err() != nil {
			return LocalFIBResult{}, ctx.Err()
		}
		return result, err
	}
}

func validLocalFIBQuery(query LocalFIBQuery) bool {
	for _, addr := range []netip.Addr{query.Source, query.Destination} {
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() || addr.Zone() != "" || addr.IsLinkLocalUnicast() {
			return false
		}
	}
	return query.Source.BitLen() == query.Destination.BitLen() && query.IngressIfIndex > 0 && query.IngressIfIndex <= math.MaxInt32 && query.ExpectedTable > 0 && query.ExpectedIfIndex > 0 && query.ExpectedIfIndex <= math.MaxInt32
}

func encodeLocalFIBQuery(query LocalFIBQuery, seq, pid uint32) ([]byte, error) {
	if !validLocalFIBQuery(query) || seq == 0 || pid == 0 {
		return nil, ErrLocalRoutesUnknown
	}
	family := uint8(unix.AF_INET)
	bits := uint8(32)
	if query.Source.Is6() {
		family, bits = unix.AF_INET6, 128
	}
	// Without LOOKUP_TABLE Linux may report main (254) even when a policy rule
	// selected a different table; FIB_MATCH alone is not sufficient.
	base, err := (&rtnetlink.RouteMessage{Family: family, DstLength: bits, SrcLength: bits, Flags: unix.RTM_F_FIB_MATCH | unix.RTM_F_LOOKUP_TABLE}).MarshalBinary()
	if err != nil {
		return nil, ErrLocalRoutesUnknown
	}
	mark := make([]byte, 4)
	binary.NativeEndian.PutUint32(mark, query.Mark)
	iif := make([]byte, 4)
	binary.NativeEndian.PutUint32(iif, query.IngressIfIndex)
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.RTA_DST, Data: query.Destination.AsSlice()}, {Type: unix.RTA_SRC, Data: query.Source.AsSlice()}, {Type: unix.RTA_MARK, Data: mark}, {Type: unix.RTA_IIF, Data: iif}})
	if err != nil {
		return nil, ErrLocalRoutesUnknown
	}
	payload := append(base, attrs...)
	message := netlink.Message{Header: netlink.Header{Length: uint32(unix.NLMSG_HDRLEN + len(payload)), Type: netlink.HeaderType(unix.RTM_GETROUTE), Flags: netlink.Request, Sequence: seq, PID: pid}, Data: payload}
	data, err := message.MarshalBinary()
	if err != nil {
		return nil, ErrLocalRoutesUnknown
	}
	return data, nil
}

func decodeLocalFIBReply(data []byte, flags int, source unix.Sockaddr, seq, pid uint32, query LocalFIBQuery) (LocalFIBResult, error) {
	if !validLocalFIBQuery(query) || len(data) == 0 || len(data) > maxRouteDatagram || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	sender, ok := source.(*unix.SockaddrNetlink)
	if !ok || sender == nil || sender.Family != unix.AF_NETLINK || sender.Pid != 0 || sender.Groups != 0 {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil || len(messages) != 1 {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	message := messages[0]
	if (int(message.Header.Len)+3)&^3 != len(data) || message.Header.Seq != seq || message.Header.Pid != pid || message.Header.Flags != 0 {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	if message.Header.Type == unix.NLMSG_ERROR {
		if len(message.Data) < 4 {
			return LocalFIBResult{}, ErrLocalRoutesUnknown
		}
		code := int32(binary.NativeEndian.Uint32(message.Data))
		if code < 0 && (errors.Is(syscall.Errno(-code), unix.EACCES) || errors.Is(syscall.Errno(-code), unix.EPERM)) {
			return LocalFIBResult{}, ErrLocalRoutesPermission
		}
		return LocalFIBResult{Status: LocalFIBUnknown}, nil
	}
	if message.Header.Type != unix.RTM_NEWROUTE {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	route, err := decodeFIBRoute(message.Data, query.IngressIfIndex)
	if err != nil {
		return LocalFIBResult{}, ErrLocalRoutesUnknown
	}
	if route.Unsupported || route.Type != unix.RTN_UNICAST || !route.Destination.Contains(query.Destination) || (query.Destination.Is4() && route.Family != "ipv4") || (query.Destination.Is6() && route.Family != "ipv6") {
		return LocalFIBResult{Status: LocalFIBUnknown}, nil
	}
	status := LocalFIBMismatch
	if route.Table == query.ExpectedTable && route.OutputIfIndex == query.ExpectedIfIndex {
		status = LocalFIBMatch
	}
	return LocalFIBResult{Status: status, Route: route}, nil
}

// Validate lookup metadata before removing it. A preferred local source does
// not affect a forwarded lookup with the explicitly requested source.
func decodeFIBRoute(data []byte, ingress uint32) (LocalRoute, error) {
	if len(data) < unix.SizeofRtMsg || len(data) > maxRouteDatagram {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	attrs, err := parseLinuxAttributes(data[unix.SizeofRtMsg:])
	if err != nil {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	seen := map[uint16]bool{}
	kept := make([]netlink.Attribute, 0, len(attrs))
	for _, attr := range attrs {
		typ := attr.Type & ^(netlink.Nested | netlink.NetByteOrder)
		if seen[typ] {
			return LocalRoute{}, ErrLocalRoutesUnknown
		}
		seen[typ] = true
		switch typ {
		case unix.RTA_IIF:
			if attr.Type != typ || len(attr.Data) != 4 || binary.NativeEndian.Uint32(attr.Data) != ingress {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
		case unix.RTA_CACHEINFO:
			if attr.Type != typ || len(attr.Data) != 32 || int32(binary.NativeEndian.Uint32(attr.Data[8:12])) < 0 || binary.NativeEndian.Uint32(attr.Data[12:16]) != 0 {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
		case unix.RTA_PREF:
			if !validRouterPreference(attr) {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
		case unix.RTA_PREFSRC:
			if addr := preferredSource(data[0], attr); !addr.IsGlobalUnicast() {
				return LocalRoute{}, ErrLocalRoutesUnknown
			}
		default:
			kept = append(kept, attr)
		}
	}
	encoded, err := netlink.MarshalAttributes(kept)
	if err != nil {
		return LocalRoute{}, ErrLocalRoutesUnknown
	}
	filtered := append(append([]byte(nil), data[:unix.SizeofRtMsg]...), encoded...)
	return decodeLocalRoute(filtered)
}

func validRouterPreference(attr netlink.Attribute) bool {
	return attr.Type == unix.RTA_PREF && len(attr.Data) == 1 && (attr.Data[0] == 0 || attr.Data[0] == 1 || attr.Data[0] == 3)
}

func preferredSource(family uint8, attr netlink.Attribute) netip.Addr {
	addr, ok := netip.AddrFromSlice(attr.Data)
	if attr.Type != unix.RTA_PREFSRC || !ok || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() ||
		!(family == unix.AF_INET && addr.Is4() || family == unix.AF_INET6 && addr.Is6()) {
		return netip.Addr{}
	}
	return addr
}
