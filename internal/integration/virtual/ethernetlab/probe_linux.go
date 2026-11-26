//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

func probeHTTP(source, target, expected string) error {
	local, localErr := netip.ParseAddr(source)
	remote, remoteErr := netip.ParseAddrPort(target)
	if localErr != nil || remoteErr != nil || !local.IsGlobalUnicast() || !remote.Addr().IsGlobalUnicast() ||
		local.BitLen() != remote.Addr().BitLen() || remote.Port() == 0 || expected != "allow" && expected != "deny" {
		return errors.New("expected source address, target address and port of the same family, and allow or deny")
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: local.AsSlice()}, Timeout: 5 * time.Second}
	if expected == "deny" {
		dialer.Timeout = 2 * time.Second
		connection, err := dialer.DialContext(context.Background(), "tcp", remote.String())
		if err == nil {
			_ = connection.Close()
			return fmt.Errorf("unexpected TCP connection %s -> %s", local, remote)
		}
		var networkError net.Error
		if !errors.As(err, &networkError) || !networkError.Timeout() {
			return fmt.Errorf("TCP %s -> %s: %w", local, remote, err)
		}
		fmt.Printf("TCP %s -> %s blocked (connect timeout)\n", local, remote)
		return nil
	}
	transport := &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true}
	client := http.Client{Transport: transport, Timeout: 6 * time.Second}
	response, err := client.Get("http://" + remote.String() + "/")
	if err != nil {
		return fmt.Errorf("TCP %s -> %s: %w", local, remote, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 256))
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "isolated-egress "+local.String()+"\n" {
		return fmt.Errorf("unexpected TCP %s -> %s result: HTTP %d %q (%v)", local, remote, response.StatusCode, body, err)
	}
	fmt.Printf("TCP %s -> %s allowed: %s", local, remote, body)
	return nil
}
