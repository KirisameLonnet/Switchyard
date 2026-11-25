//go:build linux

// The probe is used only by the isolated Linux routing fixture.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	args := os.Args[1:]
	if len(args) < 3 {
		os.Exit(2)
	}
	var err error
	switch args[0] {
	case "echo":
		if len(args[1:])%2 != 0 {
			os.Exit(2)
		}
		err = echoAll(args[1:])
	case "roundtrip", "roundtrip-pmtu":
		if len(args) != 5 {
			os.Exit(2)
		}
		count, e := strconv.Atoi(args[3])
		if e != nil || count < 1 || count > 4096 {
			os.Exit(2)
		}
		err = roundtrip(args[1], args[2], net.ParseIP(args[4]), count, args[0] == "roundtrip-pmtu")
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func echoAll(endpoints []string) error {
	var waiting sync.WaitGroup
	waiting.Add(len(endpoints) / 2)
	closed := make(chan error, len(endpoints)/2)
	for i := 0; i < len(endpoints); i += 2 {
		network, address := endpoints[i], endpoints[i+1]
		go func() { closed <- echo(network, address, waiting.Done) }()
	}
	go func() {
		waiting.Wait()
		fmt.Println("ready")
	}()
	return <-closed
}

func echo(network, address string, ready func()) error {
	switch network {
	case "tcp4", "tcp6":
		listener, err := net.Listen(network, address)
		if err != nil {
			return err
		}
		defer listener.Close()
		ready()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, _ = io.Copy(conn, conn)
			_ = conn.Close()
		}
	case "udp4", "udp6":
		listener, err := net.ListenPacket(network, address)
		if err != nil {
			return err
		}
		defer listener.Close()
		ready()
		buf := make([]byte, 4096)
		for {
			n, peer, err := listener.ReadFrom(buf)
			if err != nil {
				return err
			}
			if _, err := listener.WriteTo(buf[:n], peer); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported test transport")
	}
}

func roundtrip(network, address string, source net.IP, size int, strictMTU bool) error {
	if source == nil {
		return fmt.Errorf("invalid fixture source")
	}
	dialer := net.Dialer{Timeout: 750 * time.Millisecond}
	switch network {
	case "tcp4", "tcp6":
		dialer.LocalAddr = &net.TCPAddr{IP: source}
	case "udp4", "udp6":
		dialer.LocalAddr = &net.UDPAddr{IP: source}
	default:
		return fmt.Errorf("unsupported test transport")
	}
	conn, err := dialer.Dial(network, address)
	if err != nil {
		return err
	}
	defer conn.Close()
	if udp, ok := conn.(*net.UDPConn); ok && (strictMTU || size > 1280) {
		discovery := unix.IP_PMTUDISC_DONT
		if strictMTU {
			discovery = unix.IP_PMTUDISC_DO
		}
		if err := setPathMTUDiscovery(udp, network, discovery); err != nil {
			return err
		}
	}
	if err := conn.SetDeadline(time.Now().Add(750 * time.Millisecond)); err != nil {
		return err
	}
	sent := bytes.Repeat([]byte("P"), size)
	if _, err := conn.Write(sent); err != nil {
		return err
	}
	received := make([]byte, size)
	if _, err := io.ReadFull(conn, received); err != nil {
		return err
	}
	if !bytes.Equal(sent, received) {
		return fmt.Errorf("unexpected echo")
	}
	return nil
}

func setPathMTUDiscovery(conn *net.UDPConn, network string, discovery int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	level, option := unix.IPPROTO_IP, unix.IP_MTU_DISCOVER
	if network == "udp6" {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER
	}
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		socketErr = unix.SetsockoptInt(int(fd), level, option, discovery)
	}); err != nil {
		return err
	}
	return socketErr
}
