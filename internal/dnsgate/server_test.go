package dnsgate

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestWireUDPAndTCPWaitForGateAndCancel(t *testing.T) {
	_, gate, request := gateFixture(t)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	endpoint := netip.MustParseAddrPort(tcp.Addr().String())
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- serve(ctx, udp, tcp, gate) }()
	for _, transport := range []string{"udp", "tcp"} {
		conn, err := net.Dial(transport, endpoint.String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		var raw []byte
		if transport == "tcp" {
			if err = writeFrame(conn, request); err == nil {
				raw, err = readFrame(conn)
			}
		} else {
			_, err = conn.Write(request)
			if err == nil {
				buf := make([]byte, 4096)
				var n int
				n, err = conn.Read(buf)
				raw = buf[:n]
			}
		}
		conn.Close()
		var response dnsmessage.Message
		if err != nil || response.Unpack(raw) != nil || response.ID != 42 || response.RCode != 0 || len(response.Answers) != 1 {
			t.Fatalf("%s roundtrip: %v %+v", transport, err, response)
		}
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("listeners did not stop")
	}
}

func TestTruncatedUpstreamRetriesSameEndpointTCP(t *testing.T) {
	_, fixture, request := gateFixture(t)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	endpoint := netip.MustParseAddrPort(tcp.Addr().String())
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	done := make(chan error, 2)
	go func() {
		buf := make([]byte, 4096)
		n, peer, err := udp.ReadFromUDP(buf)
		if err == nil {
			var msg dnsmessage.Message
			err = msg.Unpack(buf[:n])
			msg.Response = true
			msg.Truncated = true
			raw, _ := msg.Pack()
			_, err = udp.WriteToUDP(raw, peer)
		}
		done <- err
	}()
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		raw, err := readFrame(conn)
		if err == nil {
			raw, err = fixture.Exchange(context.Background(), endpoint, raw)
			if err == nil {
				err = writeFrame(conn, raw)
			}
		}
		done <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	answer, err := Exchange(ctx, endpoint, request)
	var msg dnsmessage.Message
	if err != nil || msg.Unpack(answer) != nil || msg.Truncated || len(msg.Answers) != 1 {
		t.Fatalf("fallback: %v %+v", err, msg)
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
