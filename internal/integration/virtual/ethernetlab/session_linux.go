//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

// observeSession sends both HTTP requests over one real TCP connection, with
// the install and router Apply between requests on the fixture's signal.
func observeSession(args []string) error {
	return observeSessionWithin(args, 60*time.Second)
}

func observeSessionWithin(args []string, maximum time.Duration) error {
	source, srcErr := netip.ParseAddr(args[0])
	target, dstErr := netip.ParseAddrPort(args[1])
	after, ready, expected := args[2], args[3], args[4]
	if srcErr != nil || dstErr != nil || !source.IsGlobalUnicast() || !target.Addr().IsGlobalUnicast() ||
		source.BitLen() != target.Addr().BitLen() || target.Port() == 0 || expected != "allow" && expected != "drop" {
		return errors.New("invalid isolated TCP session probe input")
	}
	dialer := net.Dialer{Timeout: 4 * time.Second, LocalAddr: &net.TCPAddr{IP: source.AsSlice()}}
	conn, err := dialer.Dial("tcp", target.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	request := func() error {
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", target); err != nil {
			return err
		}
		reply, err := http.ReadResponse(reader, nil)
		if err != nil {
			return err
		}
		defer reply.Body.Close()
		data, err := io.ReadAll(io.LimitReader(reply.Body, 128))
		if err != nil || reply.StatusCode != http.StatusOK || reply.Close || string(data) != "isolated-egress "+source.String()+"\n" {
			return errors.New("isolated TCP session returned an unexpected response")
		}
		return nil
	}
	if err := request(); err != nil {
		return err
	}
	if err := os.WriteFile(ready, nil, 0600); err != nil {
		return err
	}
	for deadline := time.Now().Add(maximum); time.Now().Before(deadline); {
		if _, err := os.Stat(after); err == nil {
			err = request()
			var networkErr net.Error
			if expected == "allow" && err == nil || expected == "drop" && errors.As(err, &networkErr) && networkErr.Timeout() {
				fmt.Printf("Existing TCP session from %s matched expected %s after apply.\n", source, expected)
				return nil
			}
			return fmt.Errorf("existing TCP session from %s expected %s, got %v", source, expected, err)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("no post-apply signal for isolated TCP session")
}
