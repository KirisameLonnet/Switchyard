//go:build freebsd

package opnsense

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

var ErrManagementPath = errors.New("OPNsense management path could not be verified")

type managementRoute struct {
	Interface string
	Index     int
	MAC       string
	NextHop   string
}

// ObserveManagementPath verifies a fresh TLS connection across the expected
// native route and source address. Its digest binds the observed local path
// and the independently pinned endpoint for comparison before and after PF.
func ObserveManagementPath(ctx context.Context, path ManagementPath, dataDevices map[string]bool) (string, error) {
	peerKey, err := hex.DecodeString(path.PeerKeyDigest)
	if ctx == nil || !validGateway(path.Device) || dataDevices[path.Device] || !managementAddress(path.Source) ||
		!managementAddress(path.Endpoint.Addr()) || !path.Endpoint.IsValid() || path.Endpoint.Port() == 0 ||
		path.Source == path.Endpoint.Addr() || path.Source.BitLen() != path.Endpoint.Addr().BitLen() ||
		path.TLSName == "" || len(path.TLSName) > 253 || err != nil || len(peerKey) != sha256.Size ||
		hex.EncodeToString(peerKey) != path.PeerKeyDigest || len(path.CAPEM) > 64<<10 {
		return "", ErrManagementPath
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM([]byte(path.CAPEM)) {
		return "", ErrManagementPath
	}
	before, err := observeManagementRoute(ctx, path)
	if err != nil {
		return "", err
	}
	for name := range dataDevices {
		device, err := net.InterfaceByName(name)
		if err != nil || device.Index == before.Index || device.HardwareAddr.String() == before.MAC {
			return "", ErrManagementPath
		}
	}
	network := "tcp4"
	if path.Source.Is6() {
		network = "tcp6"
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: path.Source.AsSlice()}},
		Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: ca, ServerName: path.TLSName,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return ErrManagementPath
				}
				digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
				if hex.EncodeToString(digest[:]) != path.PeerKeyDigest {
					return ErrManagementPath
				}
				return nil
			}}}
	if path.ClientCertificate != nil {
		dialer.Config.Certificates = []tls.Certificate{*path.ClientCertificate}
		dialer.Config.NextProtos = []string{"h2"}
	}
	connection, err := dialer.DialContext(ctx, network, path.Endpoint.String())
	if err != nil {
		return "", ErrManagementPath
	}
	local, localErr := netip.ParseAddrPort(connection.LocalAddr().String())
	remote, remoteErr := netip.ParseAddrPort(connection.RemoteAddr().String())
	protocol := connection.(*tls.Conn).ConnectionState().NegotiatedProtocol
	_ = connection.Close()
	if localErr != nil || remoteErr != nil || local.Addr() != path.Source || remote != path.Endpoint || path.ClientCertificate != nil && protocol != "h2" {
		return "", ErrManagementPath
	}
	after, err := observeManagementRoute(ctx, path)
	if err != nil || after != before {
		return "", ErrManagementPath
	}
	raw, err := json.Marshal(struct {
		Route    managementRoute
		Source   netip.Addr
		Endpoint netip.AddrPort
		TLSName  string
		PeerKey  string
	}{before, path.Source, path.Endpoint, path.TLSName, path.PeerKeyDigest})
	if err != nil {
		return "", ErrManagementPath
	}
	return hashObservation(string(raw)), nil
}

func ManagementDevice(ctx context.Context, endpoint netip.Addr) (string, error) {
	route, err := nativeRouteTo(ctx, endpoint)
	if err != nil || !validGateway(route.device) {
		return "", ErrManagementPath
	}
	return route.device, nil
}

func managementAddress(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.Is4In6() && address.Zone() == ""
}

func observeManagementRoute(ctx context.Context, path ManagementPath) (managementRoute, error) {
	var empty managementRoute
	device, err := net.InterfaceByName(path.Device)
	if err != nil || device.Index <= 0 || len(device.HardwareAddr) != 6 || device.Flags&net.FlagUp == 0 || device.Flags&net.FlagLoopback != 0 {
		return empty, ErrManagementPath
	}
	addresses, err := device.Addrs()
	if err != nil {
		return empty, ErrManagementPath
	}
	var sourcePresent bool
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr() == path.Source {
			sourcePresent = true
		}
	}
	if !sourcePresent {
		return empty, ErrManagementPath
	}
	route, err := nativeRouteTo(ctx, path.Endpoint.Addr())
	if err != nil {
		return empty, ErrManagementPath
	}
	if route.device != device.Name {
		return empty, ErrManagementPath
	}
	return managementRoute{device.Name, device.Index, device.HardwareAddr.String(), route.nextHop}, nil
}

type routeSelection struct {
	device  string
	nextHop string
	direct  bool
}

func nativeRouteTo(ctx context.Context, address netip.Addr) (routeSelection, error) {
	var empty routeSelection
	family := "-4"
	if address.Is6() {
		family = "-6"
	}
	result, err := query(ctx, "/sbin/route", family, "-n", "get", address.String())
	if err != nil {
		return empty, err
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(result, "\n") {
		key, value, present := strings.Cut(strings.TrimSpace(line), ":")
		if present {
			if _, duplicate := fields[key]; duplicate {
				return empty, ErrManagementPath
			}
			fields[key] = strings.TrimSpace(value)
		}
	}
	flags := strings.Split(strings.Trim(fields["flags"], "<>"), ",")
	var up, gateway bool
	for _, flag := range flags {
		if flag == "BLACKHOLE" || flag == "REJECT" || flag == "LOCAL" {
			return empty, ErrManagementPath
		}
		up = up || flag == "UP"
		gateway = gateway || flag == "GATEWAY"
	}
	if !validGateway(fields["interface"]) || !up {
		return empty, ErrManagementPath
	}
	return routeSelection{fields["interface"], fields["gateway"], !gateway}, nil
}
