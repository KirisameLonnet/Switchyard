// The probe is used only in the isolated OPNsense guest.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const target = "203.0.113.70:43202"
const targetUDP6 = "[2001:db8:400::70]:43203"
const udpRequest = "switchyard-vnet-probe"

func main() {
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "serve":
		err = serve(target, os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "connect":
		err = probe(os.Args[2], target, os.Args[3])
	case len(os.Args) == 4 && os.Args[1] == "serve-tcp":
		err = serve(os.Args[2], os.Args[3])
	case len(os.Args) == 5 && os.Args[1] == "connect-tcp":
		err = probe(os.Args[2], os.Args[3], os.Args[4])
	case len(os.Args) == 3 && os.Args[1] == "serve-udp6":
		err = serveUDP6(os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "connect-udp6":
		err = probeUDP6(os.Args[2], os.Args[3])
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serveUDP6(peer string) error {
	listener, err := net.ListenPacket("udp6", targetUDP6)
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println("ready")
	input := make([]byte, 64)
	for {
		n, address, err := listener.ReadFrom(input)
		if err != nil {
			return err
		}
		if string(input[:n]) != udpRequest {
			continue
		}
		if _, err := listener.WriteTo([]byte(peer), address); err != nil {
			// An intentionally missing return route must not stop the
			// receiver before the recovery probe.
			fmt.Fprintln(os.Stderr, "UDP reply:", err)
		}
	}
}

func probeUDP6(source, want string) error {
	local, err := net.ResolveUDPAddr("udp6", source)
	if err != nil {
		return err
	}
	remote, err := net.ResolveUDPAddr("udp6", targetUDP6)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp6", local, remote)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte(udpRequest)); err != nil {
		return err
	}
	reply := make([]byte, 32)
	n, err := conn.Read(reply)
	if err != nil {
		var timeout net.Error
		if want == "blocked" && errors.As(err, &timeout) && timeout.Timeout() {
			return nil
		}
		return err
	}
	if want == "blocked" || string(reply[:n]) != want {
		return fmt.Errorf("source %s received a UDP reply from %q, wanted %q", source, reply[:n], want)
	}
	return nil
}

func serve(target, peer string) error {
	listener, err := net.Listen("tcp4", target)
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println("ready")
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(conn, peer)
		_ = conn.Close()
	}
}

func probe(source, target, want string) error {
	local, err := net.ResolveTCPAddr("tcp4", source)
	if err != nil {
		return err
	}
	dial := net.Dialer{LocalAddr: local, Timeout: 2 * time.Second}
	conn, err := dial.Dial("tcp4", target)
	if err != nil {
		var timeout net.Error
		if want == "blocked" && errors.As(err, &timeout) && timeout.Timeout() {
			return nil
		}
		return err
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	actual, err := io.ReadAll(io.LimitReader(conn, 32))
	if err != nil {
		return err
	}
	if want == "blocked" || string(actual) != want {
		return fmt.Errorf("source %s connected to %q, wanted %q", source, actual, want)
	}
	return nil
}
