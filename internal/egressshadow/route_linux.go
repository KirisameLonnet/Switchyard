//go:build linux

package egressshadow

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// selectedRoute is the egress the kernel chooses for one flow. It is a
// selection, not a lease match: the reader reports what the kernel decides and
// claims nothing about authorization, forwarding or installation.
type selectedRoute struct {
	Table   uint32
	Egress  string
	Gateway netip.Addr
}

// selectEgress issues one RTM_GETROUTE for a forwarded flow and returns the
// egress the kernel selected. Only attributes the decision needs are required;
// a reply that names no egress is an error, never an implicit direct path.
func selectEgress(ctx context.Context, source, destination netip.Addr, mark uint32, ingress uint32) (selectedRoute, error) {
	if ctx == nil || !source.IsValid() || !destination.IsValid() || source.BitLen() != destination.BitLen() ||
		!source.Is4() || ingress == 0 {
		return selectedRoute{}, ErrNativeProbe
	}
	if err := ctx.Err(); err != nil {
		return selectedRoute{}, err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return selectedRoute{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return selectedRoute{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return selectedRoute{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	local, ok := addr.(*unix.SockaddrNetlink)
	if !ok || local.Pid == 0 {
		return selectedRoute{}, ErrNativeProbe
	}
	request, err := encodeEgressQuery(source, destination, mark, ingress, 1, local.Pid)
	if err != nil {
		return selectedRoute{}, err
	}
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return selectedRoute{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	buffer := make([]byte, 8192)
	for {
		if err := ctx.Err(); err != nil {
			return selectedRoute{}, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return selectedRoute{}, fmt.Errorf("%w: the kernel did not answer", ErrNativeProbe)
		}
		wait := 100 * time.Millisecond
		if remaining < wait {
			wait = remaining
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(poll, int((wait+time.Millisecond-1)/time.Millisecond)); errors.Is(err, unix.EINTR) {
			continue
		} else if err != nil {
			return selectedRoute{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
		}
		if poll[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, _, flags, _, err := unix.Recvmsg(fd, buffer, nil, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return selectedRoute{}, fmt.Errorf("%w: %v", ErrNativeProbe, err)
		}
		if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n == 0 || n > len(buffer) {
			return selectedRoute{}, ErrNativeProbe
		}
		return decodeEgressReply(buffer[:n], 1, local.Pid)
	}
}

func encodeEgressQuery(source, destination netip.Addr, mark, ingress, seq, pid uint32) ([]byte, error) {
	if !source.Is4() || !destination.Is4() || ingress == 0 || seq == 0 || pid == 0 {
		return nil, ErrNativeProbe
	}
	src := source.As4()
	dst := destination.As4()
	markBytes := make([]byte, 4)
	binary.NativeEndian.PutUint32(markBytes, mark)
	iifBytes := make([]byte, 4)
	binary.NativeEndian.PutUint32(iifBytes, ingress)
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.RTA_SRC, Data: src[:]},
		{Type: unix.RTA_DST, Data: dst[:]},
		{Type: unix.RTA_MARK, Data: markBytes},
		{Type: unix.RTA_IIF, Data: iifBytes},
	})
	if err != nil {
		return nil, ErrNativeProbe
	}
	header := make([]byte, unix.SizeofRtMsg)
	header[0] = unix.AF_INET
	header[1] = 32
	message := append(header, attrs...)
	nlh := make([]byte, unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint32(nlh[0:], uint32(unix.SizeofNlMsghdr+len(message)))
	binary.NativeEndian.PutUint16(nlh[4:], unix.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(nlh[6:], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(nlh[8:], seq)
	binary.NativeEndian.PutUint32(nlh[12:], pid)
	return append(nlh, message...), nil
}

// decodeEgressReply reads one RTM_NEWROUTE and returns the selected egress.
// A route error, an unexpected message or a reply naming no output device is an
// error: an unproven egress must never be reported as a match.
func decodeEgressReply(data []byte, seq, pid uint32) (selectedRoute, error) {
	var empty selectedRoute
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil || len(messages) != 1 {
		return empty, ErrNativeProbe
	}
	message := messages[0]
	if message.Header.Seq != seq || message.Header.Pid != pid {
		return empty, ErrNativeProbe
	}
	if message.Header.Type == unix.NLMSG_ERROR {
		return empty, fmt.Errorf("%w: the kernel refused the lookup", ErrNativeProbe)
	}
	if message.Header.Type != unix.RTM_NEWROUTE || len(message.Data) < unix.SizeofRtMsg || message.Data[0] != unix.AF_INET {
		return empty, ErrNativeProbe
	}
	// rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
	routeType := message.Data[7]
	if routeType != unix.RTN_UNICAST {
		return empty, fmt.Errorf("%w: the kernel selected no unicast route", ErrNativeProbe)
	}
	attrs, err := netlink.UnmarshalAttributes(message.Data[unix.SizeofRtMsg:])
	if err != nil {
		return empty, ErrNativeProbe
	}
	seen := make(map[uint16]bool, len(attrs))
	selected := selectedRoute{Table: unix.RT_TABLE_MAIN}
	for _, attr := range attrs {
		typ := attr.Type & ^(netlink.Nested | netlink.NetByteOrder)
		if seen[typ] {
			return empty, ErrNativeProbe
		}
		seen[typ] = true
		switch typ {
		case unix.RTA_TABLE:
			if len(attr.Data) != 4 {
				return empty, ErrNativeProbe
			}
			selected.Table = binary.NativeEndian.Uint32(attr.Data)
		case unix.RTA_OIF:
			if len(attr.Data) != 4 {
				return empty, ErrNativeProbe
			}
			// The name is resolved in the thread's namespace, never from the net
			// package's cached interface table.
			name, err := linkName(int(binary.NativeEndian.Uint32(attr.Data)))
			if err != nil {
				return empty, err
			}
			selected.Egress = name
		case unix.RTA_GATEWAY:
			gateway, ok := netip.AddrFromSlice(attr.Data)
			if !ok || !gateway.Unmap().Is4() {
				return empty, ErrNativeProbe
			}
			selected.Gateway = gateway.Unmap()
		}
	}
	if selected.Egress == "" {
		return empty, fmt.Errorf("%w: the lookup named no output device", ErrNativeProbe)
	}
	return selected, nil
}
