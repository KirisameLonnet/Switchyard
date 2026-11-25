package inventory

import (
	"context"
	"errors"

	"golang.org/x/sys/unix"
)

var ErrLocalRoutingChanged = errors.New("local routing changed during observation")

// ObserveStableLocalRouting brackets a bounded read in the caller's current
// network namespace with native change notifications. The callback must not
// change namespaces. Any routed state notification or notification loss makes
// the observation unusable. The bracket does not lock routing after it ends.
func ObserveStableLocalRouting(ctx context.Context, read func() error) error {
	if ctx == nil || read == nil {
		return ErrLocalRoutesUnknown
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return routeErr(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return routeErr(err)
	}
	for _, group := range []int{
		unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV6_IFADDR,
		unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE, unix.RTNLGRP_IPV4_RULE,
		unix.RTNLGRP_IPV6_RULE, unix.RTNLGRP_NEXTHOP,
	} {
		if err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, group); err != nil {
			return routeErr(err)
		}
	}
	if err := read(); err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Any notification invalidates the bracket. A one-byte peek is
		// sufficient to detect pending datagrams, truncation and ENOBUFS.
		var data [1]byte
		_, _, _, _, err := unix.Recvmsg(fd, data[:], nil, unix.MSG_PEEK)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			return nil
		default:
			return ErrLocalRoutingChanged
		}
	}
}
