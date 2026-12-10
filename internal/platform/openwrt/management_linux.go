//go:build linux

package openwrt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var ErrManagementPath = errors.New("OpenWrt independent management path could not be verified")

type managementLink struct {
	Network string   `json:"network"`
	Device  string   `json:"device"`
	Index   int      `json:"index"`
	MAC     string   `json:"mac"`
	Lower   []string `json:"lower"`
}

func ObserveManagementPath(ctx context.Context, path ManagementPath, dataDevice string) (string, error) {
	if ctx == nil || !nativeIdentifier(path.Network) || !nativeIdentifier(dataDevice) ||
		path.Endpoint.Port() == 0 || path.TLSName == "" || len(path.TLSName) > 253 || len(path.CAPEM) > 64<<10 {
		return "", ErrManagementPath
	}
	key, err := hex.DecodeString(path.PeerKeyDigest)
	ca := x509.NewCertPool()
	if err != nil || len(key) != 32 || hex.EncodeToString(key) != path.PeerKeyDigest || !ca.AppendCertsFromPEM([]byte(path.CAPEM)) {
		return "", ErrManagementPath
	}
	// A loopback endpoint means the controller listens on this node. That only
	// proves the first hop is local: a forwarder (socat, ssh -L, nft redirect)
	// behind the loopback listener could still ride the data plane. Deployments
	// must point loopback endpoints at a co-resident serve, never a forwarder;
	// controller identity is still pinned by CA, TLS name and peer key.
	if path.Source.IsLoopback() && path.Endpoint.Addr().IsLoopback() {
		return observeLocalManagementPath(ctx, path, ca)
	}
	if !managementAddress(path.Source) || !managementAddress(path.Endpoint.Addr()) || path.Source == path.Endpoint.Addr() ||
		path.Source.BitLen() != path.Endpoint.Addr().BitLen() {
		return "", ErrManagementPath
	}
	before, err := observeManagementLink(ctx, path, dataDevice)
	if err != nil {
		return "", err
	}
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 4 * time.Second, LocalAddr: &net.TCPAddr{IP: path.Source.AsSlice()},
			ControlContext: func(_ context.Context, _, _ string, socket syscall.RawConn) error {
				var bindErr error
				err := socket.Control(func(fd uintptr) {
					bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, before.Device)
				})
				return errors.Join(err, bindErr)
			}},
		Config: managementTLSConfig(path, ca),
	}
	network := "tcp4"
	if path.Source.Is6() {
		network = "tcp6"
	}
	probe, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	connection, err := dialer.DialContext(probe, network, path.Endpoint.String())
	if err != nil {
		return "", ErrManagementPath
	}
	local, localErr := netip.ParseAddrPort(connection.LocalAddr().String())
	remote, remoteErr := netip.ParseAddrPort(connection.RemoteAddr().String())
	_ = connection.Close()
	if localErr != nil || remoteErr != nil || local.Addr() != path.Source || remote != path.Endpoint {
		return "", ErrManagementPath
	}
	after, err := observeManagementLink(ctx, path, dataDevice)
	if err != nil || before.Network != after.Network || before.Device != after.Device || before.Index != after.Index ||
		before.MAC != after.MAC || !slices.Equal(before.Lower, after.Lower) {
		return "", ErrManagementPath
	}
	raw, err := json.Marshal(struct {
		Link     managementLink
		Source   netip.Addr
		Endpoint netip.AddrPort
		TLSName  string
		PeerKey  string
	}{before, path.Source, path.Endpoint, path.TLSName, path.PeerKeyDigest})
	if err != nil {
		return "", ErrManagementPath
	}
	return observationDigest(raw), nil
}

// observeLocalManagementPath verifies a management endpoint on the same
// loopback. That connection never reaches a data-plane interface, so no link
// or data-device separation applies.
func observeLocalManagementPath(ctx context.Context, path ManagementPath, ca *x509.CertPool) (string, error) {
	if !path.Source.IsLoopback() || !path.Endpoint.Addr().IsLoopback() ||
		path.Source.BitLen() != path.Endpoint.Addr().BitLen() || path.Source.Zone() != "" || path.Endpoint.Addr().Zone() != "" {
		return "", ErrManagementPath
	}
	network := "tcp4"
	if path.Source.Is6() {
		network = "tcp6"
	}
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 4 * time.Second, LocalAddr: &net.TCPAddr{IP: path.Source.AsSlice()}},
		Config:    managementTLSConfig(path, ca),
	}
	probe, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	connection, err := dialer.DialContext(probe, network, path.Endpoint.String())
	if err != nil {
		return "", ErrManagementPath
	}
	local, localErr := netip.ParseAddrPort(connection.LocalAddr().String())
	remote, remoteErr := netip.ParseAddrPort(connection.RemoteAddr().String())
	_ = connection.Close()
	if localErr != nil || remoteErr != nil || local.Addr() != path.Source || remote != path.Endpoint {
		return "", ErrManagementPath
	}
	raw, err := json.Marshal(struct {
		Network  string
		Source   netip.Addr
		Endpoint netip.AddrPort
		TLSName  string
		PeerKey  string
	}{path.Network, path.Source, path.Endpoint, path.TLSName, path.PeerKeyDigest})
	if err != nil {
		return "", ErrManagementPath
	}
	return observationDigest(raw), nil
}

func managementTLSConfig(path ManagementPath, ca *x509.CertPool) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: ca, ServerName: path.TLSName,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || observationDigest(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != path.PeerKeyDigest {
				return ErrManagementPath
			}
			return nil
		}}
	if path.ClientCertificate != nil {
		config.Certificates = []tls.Certificate{*path.ClientCertificate}
		config.NextProtos = []string{"h2"}
	}
	return config
}

func managementAddress(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == ""
}

func observeManagementLink(ctx context.Context, path ManagementPath, dataDevice string) (managementLink, error) {
	var empty managementLink
	raw, err := nativeQuery(ctx, "/bin/ubus", "call", "network.interface", "dump")
	if err != nil {
		return empty, ErrManagementPath
	}
	interfaces, err := parseInterfaces(raw)
	if err != nil {
		return empty, ErrManagementPath
	}
	i := slices.IndexFunc(interfaces, func(row NetworkInterface) bool { return row.Section == path.Network })
	if i < 0 {
		return empty, ErrManagementPath
	}
	row := interfaces[i]
	if !row.Up || !row.Available || row.Pending || row.Dynamic || row.L3Device == "" || row.L3Device == dataDevice {
		return empty, ErrManagementPath
	}
	dev, err := net.InterfaceByName(row.L3Device)
	if err != nil || dev.Index <= 0 || len(dev.HardwareAddr) != 6 || dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 {
		return empty, ErrManagementPath
	}
	data, err := net.InterfaceByName(dataDevice)
	if err != nil || data.Index == dev.Index || slices.Equal(data.HardwareAddr, dev.HardwareAddr) {
		return empty, ErrManagementPath
	}
	addresses, err := dev.Addrs()
	if err != nil || !slices.ContainsFunc(addresses, func(addr net.Addr) bool {
		prefix, err := netip.ParsePrefix(addr.String())
		return err == nil && prefix.Addr() == path.Source
	}) {
		return empty, ErrManagementPath
	}
	lower, err := managementLinkDevices(dev.Name)
	if err != nil {
		return empty, ErrManagementPath
	}
	dataLower, err := managementLinkDevices(data.Name)
	if err != nil || slices.ContainsFunc(dataLower, func(name string) bool { return slices.Contains(lower, name) }) {
		return empty, ErrManagementPath
	}
	return managementLink{Network: row.Section, Device: dev.Name, Index: dev.Index, MAC: dev.HardwareAddr.String(), Lower: lower}, nil
}

func managementLinkDevices(root string) ([]string, error) {
	var discovered []string
	next := []string{root}
	for len(next) != 0 {
		device := next[0]
		next = next[1:]
		if slices.Contains(discovered, device) {
			continue
		}
		if !nativeIdentifier(device) || len(discovered) >= 128 {
			return nil, ErrManagementPath
		}
		discovered = append(discovered, device)
		entries, err := os.ReadDir("/sys/class/net/" + device)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if lower, found := strings.CutPrefix(entry.Name(), "lower_"); found {
				next = append(next, lower)
			}
		}
	}
	slices.Sort(discovered)
	return discovered, nil
}
