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

func main() {
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "serve":
		err = serve(os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "connect":
		err = probe(os.Args[2], os.Args[3])
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serve(peer string) error {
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

func probe(source, want string) error {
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
