package dnsgate

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	upstreamTimeout = 5 * time.Second
	requestTimeout  = 15 * time.Second
)

// serveLimits bounds the server. Queries and connections are counted apart so
// that idle TCP clients cannot consume the capacity which answers queries.
type serveLimits struct {
	queries, connections int
	idle, write          time.Duration
}

var defaultLimits = serveLimits{queries: 64, connections: 128, idle: 10 * time.Second, write: 5 * time.Second}

// Exchange uses only the selected endpoint. Truncation retries over TCP at
// that same address; failure never selects a different resolver or route.
func Exchange(ctx context.Context, endpoint netip.AddrPort, request []byte) ([]byte, error) {
	return exchange(ctx, &net.Dialer{}, endpoint, request)
}

func exchange(ctx context.Context, dialer *net.Dialer, endpoint netip.AddrPort, request []byte) ([]byte, error) {
	query := func(network string) ([]byte, error) {
		conn, err := dialer.DialContext(ctx, network, endpoint.String())
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		deadline := time.Now().Add(upstreamTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
		if network == "tcp" {
			if err := writeFrame(conn, request); err != nil {
				return nil, err
			}
			return readFrame(conn)
		}
		if _, err := conn.Write(request); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	answer, err := query("udp")
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return query("tcp")
		}
		return nil, err
	}
	if len(answer) >= 12 && answer[2]&0x02 != 0 {
		return query("tcp")
	}
	if _, err := parseResponse(answer); err != nil {
		return nil, ErrUnverified
	}
	return answer, nil
}

// Serve binds both transports before accepting traffic. Work and idle TCP
// connections are bounded, and cancellation closes listeners and connections.
func Serve(ctx context.Context, endpoint netip.AddrPort, gate Gate) error {
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		return err
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", endpoint.String())
	if err != nil {
		return err
	}
	defer tcp.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return serve(ctx, udp, tcp, gate)
}

func serve(ctx context.Context, udp *net.UDPConn, tcp net.Listener, gate Gate) error {
	return serveWith(ctx, udp, tcp, gate, defaultLimits)
}

func serveWith(parent context.Context, udp *net.UDPConn, tcp net.Listener, gate Gate, limits serveLimits) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var wg sync.WaitGroup
	// queries is held only while Gate.Answer runs.
	queries := make(chan struct{}, limits.queries)
	gate.protected = make(chan struct{}, max(1, limits.queries/2))
	connections := make(chan struct{}, limits.connections)
	errs := make(chan error, 2)
	answer := func(client netip.Addr, raw []byte) []byte {
		defer func() { <-queries }()
		request, done := context.WithTimeout(ctx, requestTimeout)
		defer done()
		return gate.Answer(request, client, raw)
	}
	// Bounded overload fails closed; it never bypasses the gate.
	overloaded := func(raw []byte) []byte {
		gate.reject(ctx, ReasonOverload, nil)
		var request dnsmessage.Message
		if request.Unpack(raw) != nil {
			request = dnsmessage.Message{}
		}
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	serveTCP := func(conn net.Conn) {
		peer, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil {
			return
		}
		for ctx.Err() == nil {
			if conn.SetReadDeadline(time.Now().Add(limits.idle)) != nil {
				return
			}
			raw, err := readFrame(conn)
			if err != nil {
				return
			}
			var reply []byte
			select {
			case queries <- struct{}{}:
				reply = answer(peer.Addr().Unmap(), raw)
			default:
				reply = overloaded(raw)
			}
			if conn.SetWriteDeadline(time.Now().Add(limits.write)) != nil || writeFrame(conn, reply) != nil {
				return
			}
		}
	}
	go func() { <-ctx.Done(); udp.Close(); tcp.Close() }()
	go func() {
		for {
			buf := make([]byte, 65535)
			n, peer, err := udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				errs <- err
				return
			}
			select {
			case queries <- struct{}{}:
				wg.Add(1)
				go func() {
					defer wg.Done()
					reply := answer(peer.Addr().Unmap(), buf[:n])
					udp.WriteToUDPAddrPort(udpResponse(buf[:n], reply), peer)
				}()
			default:
				udp.WriteToUDPAddrPort(overloaded(buf[:n]), peer)
			}
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				errs <- err
				return
			}
			select {
			case connections <- struct{}{}:
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-connections }()
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					serveTCP(conn)
				}()
			default:
				gate.reject(ctx, ReasonTCPLimit, nil)
				conn.Close()
			}
		}
	}()
	err := <-errs
	cancel() // Also releases connections when a listener fails on its own.
	udp.Close()
	tcp.Close()
	<-errs // No new workers can start after both accept loops exit.
	wg.Wait()
	if parent.Err() != nil {
		return parent.Err()
	}
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(prefix[:])
	if n < 12 {
		return nil, ErrUnverified
	}
	data := make([]byte, int(n))
	_, err := io.ReadFull(r, data)
	return data, err
}

func writeFrame(w io.Writer, raw []byte) error {
	if len(raw) < 12 || len(raw) > 65535 {
		return ErrUnverified
	}
	frame := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(frame, uint16(len(raw)))
	copy(frame[2:], raw)
	n, err := w.Write(frame)
	if n != len(frame) {
		return errors.Join(io.ErrShortWrite, err)
	}
	return err
}
