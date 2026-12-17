//go:build linux

package dnsgate

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// BoundExchange returns an exchange whose upstream sockets carry mark as
// SO_MARK. RPDB rules owned by the binding then select the table or reject the
// lookup; a failed route surfaces as a dial or write error, never a fallback.
func BoundExchange(mark uint32) (ExchangeFunc, error) {
	if mark == 0 {
		return nil, errors.New("DNS upstream binding needs a nonzero mark")
	}
	dialer := &net.Dialer{ControlContext: func(_ context.Context, _, _ string, conn syscall.RawConn) error {
		var setErr error
		controlErr := conn.Control(func(fd uintptr) {
			setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		})
		return errors.Join(controlErr, setErr)
	}}
	return func(ctx context.Context, upstream netip.AddrPort, request []byte) ([]byte, error) {
		return exchange(ctx, dialer, upstream, request)
	}, nil
}
