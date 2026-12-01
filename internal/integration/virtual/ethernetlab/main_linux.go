//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 6 && args[0] == "gns3-wire":
		return gns3Wire(args[1], args[2], args[3], args[4], args[5])
	case len(args) == 4 && args[0] == "link":
		return relay(args[1], args[2], args[3], args[3])
	case len(args) == 5 && args[0] == "link":
		return relay(args[1], args[2], args[3], args[4])
	case len(args) >= 2 && args[0] == "serve":
		return serve(args[1:])
	case len(args) == 4 && args[0] == "probe":
		return probeHTTP(args[1], args[2], args[3])
	case len(args) == 6 && args[0] == "session":
		return observeSession(args[1:])
	case len(args) == 6 && args[0] == "session-long":
		return observeSessionWithin(args[1:], 120*time.Second)
	default:
		return errors.New("usage: ethernetlab link INTERFACE LOCAL_SOCKET PEER_SOCKET | serve ADDRESS... | probe SOURCE TARGET allow|deny")
	}
}

// Relay joins a fixture veth to QEMU's Unix datagram Ethernet backend.
// The fixture creates the veth in a disposable network namespace.
func relay(name, localPath, peerPath, peerSocketName string) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	protocol := binary.NativeEndian.Uint16([]byte{0, unix.ETH_P_ALL})
	packet, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		return err
	}
	defer unix.Close(packet)
	link := unix.SockaddrLinklayer{Ifindex: iface.Index, Protocol: protocol}
	if err := unix.Bind(packet, &link); err != nil {
		return err
	}
	if err := unix.SetsockoptInt(packet, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err != nil {
		return err
	}
	if err := unix.SetsockoptPacketMreq(packet, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
		&unix.PacketMreq{Ifindex: int32(iface.Index), Type: unix.PACKET_MR_PROMISC}); err != nil {
		return err
	}
	local := &net.UnixAddr{Name: localPath, Net: "unixgram"}
	peer := &net.UnixAddr{Name: peerPath, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", local)
	if err != nil {
		return err
	}
	defer conn.Close()
	defer os.Remove(localPath)
	finished := make(chan error, 2)
	go func() {
		frame := make([]byte, 2048)
		for {
			n, _, err := unix.Recvfrom(packet, frame, 0)
			if err != nil {
				finished <- err
				return
			}
			_, err = conn.WriteToUnix(frame[:n], peer)
			if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ECONNREFUSED) {
				finished <- err
				return
			}
		}
	}()
	go func() {
		frame := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUnix(frame)
			if err != nil {
				finished <- err
				return
			}
			if from == nil || from.Name != peerSocketName || n < 14 || n == len(frame) {
				continue
			}
			if err := unix.Sendto(packet, frame[:n], 0, &link); err != nil {
				finished <- err
				return
			}
		}
	}()
	return <-finished
}

func serve(endpoints []string) error {
	var listeners []net.Listener
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	for _, endpoint := range endpoints {
		address, err := netip.ParseAddrPort(endpoint)
		if err != nil || !address.Addr().IsGlobalUnicast() || address.Port() == 0 {
			return errors.New("expected explicit isolated peer address and port")
		}
		listener, err := net.Listen("tcp", address.String())
		if err != nil {
			return err
		}
		listeners = append(listeners, listener)
	}
	finished := make(chan error, len(listeners))
	server := http.Server{ReadHeaderTimeout: 2 * time.Second, IdleTimeout: 150 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			peer, err := netip.ParseAddrPort(req.RemoteAddr)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, "isolated-egress %s\n", peer.Addr())
		})}
	for _, listener := range listeners {
		go func() { finished <- server.Serve(listener) }()
	}
	return <-finished
}
