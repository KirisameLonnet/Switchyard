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
	var parsed dnsmessage.Message
	if parsed.Unpack(answer) != nil {
		return nil, ErrUnverified
	}
	if parsed.Truncated {
		return query("tcp")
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
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	errs := make(chan error, 2)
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
			case sem <- struct{}{}:
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					request, cancel := context.WithTimeout(ctx, requestTimeout)
					defer cancel()
					answer := gate.Answer(request, peer.Addr().Unmap(), buf[:n])
					if len(answer) > 512 {
						var msg dnsmessage.Message
						if msg.Unpack(answer) == nil {
							msg.Truncated = true
							msg.Answers, msg.Authorities, msg.Additionals = nil, nil, nil
							answer, _ = msg.Pack()
						}
					}
					udp.WriteToUDPAddrPort(answer, peer)
				}()
			default: // Bounded overload fails closed; it never bypasses the gate.
				udp.WriteToUDPAddrPort(failure(buf[:n], dnsmessage.Message{}, dnsmessage.RCodeServerFailure), peer)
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
			case sem <- struct{}{}:
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					peer, err := netip.ParseAddrPort(conn.RemoteAddr().String())
					if err != nil {
						return
					}
					for ctx.Err() == nil {
						if conn.SetDeadline(time.Now().Add(requestTimeout)) != nil {
							return
						}
						raw, err := readFrame(conn)
						if err != nil {
							return
						}
						request, cancel := context.WithTimeout(ctx, requestTimeout)
						answer := gate.Answer(request, peer.Addr().Unmap(), raw)
						cancel()
						if writeFrame(conn, answer) != nil {
							return
						}
					}
				}()
			default:
				conn.Close()
			}
		}
	}()
	err := <-errs
	udp.Close()
	tcp.Close()
	<-errs // No new workers can start after both accept loops exit.
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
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
