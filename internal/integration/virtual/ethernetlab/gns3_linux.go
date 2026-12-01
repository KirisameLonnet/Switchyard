//go:build linux

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
)

func gns3Wire(local, peer, peerSocketName, address, target string) error {
	localhost, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	gns3, err := netip.ParseAddrPort(target)
	if err != nil || !localhost.Addr().IsLoopback() || !gns3.Addr().IsLoopback() {
		return errors.New("GNS3 fixture endpoints must use loopback")
	}
	udp, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(localhost), net.UDPAddrFromAddrPort(gns3))
	if err != nil {
		return err
	}
	defer udp.Close()
	socket, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: local, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer socket.Close()
	defer os.Remove(local)
	neighbor := &net.UnixAddr{Name: peer, Net: "unixgram"}
	results := make(chan error, 2)
	go func() {
		frame := make([]byte, 2048)
		for {
			n, from, err := socket.ReadFromUnix(frame)
			if err != nil {
				results <- err
				return
			}
			if from != nil && from.Name == peerSocketName && n >= 14 && n < len(frame) {
				// Either side can finish booting before its peer.
				_, _ = udp.Write(frame[:n])
			}
		}
	}()
	go func() {
		frame := make([]byte, 2048)
		for {
			n, err := udp.Read(frame)
			if err != nil {
				// A loopback UDP receive may report ICMP before uBridge starts.
				if op, ok := err.(*net.OpError); ok && op.Op == "read" {
					continue
				}
				results <- err
				return
			}
			if n >= 14 && n < len(frame) {
				_, _ = socket.WriteToUnix(frame[:n], neighbor)
			}
		}
	}()
	return <-results
}
