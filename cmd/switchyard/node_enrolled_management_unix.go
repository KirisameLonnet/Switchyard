//go:build linux || freebsd

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	v1 "switchyard/api/switchyard/v1"
)

type enrolledManagementConnection struct {
	source      netip.Addr
	endpoint    netip.AddrPort
	name        string
	peerDigest  string
	certificate *tls.Certificate
}

// enrolledManagementTarget is the parsed inventory endpoint. The host may be
// a literal address or a DNS name; addrs pins every acceptable resolved
// address so the TLS peer is checked against the address that was dialed.
type enrolledManagementTarget struct {
	host  string
	port  uint16
	addrs []netip.Addr
}

func (t enrolledManagementTarget) String() string {
	return net.JoinHostPort(t.host, strconv.FormatUint(uint64(t.port), 10))
}

func (t enrolledManagementTarget) contains(endpoint netip.AddrPort) bool {
	return endpoint.Port() == t.port && slices.Contains(t.addrs, endpoint.Addr())
}

func resolveEnrolledManagementTarget(ctx context.Context, raw string) (enrolledManagementTarget, error) {
	var empty enrolledManagementTarget
	host, port, err := net.SplitHostPort(raw)
	if err != nil || host == "" {
		return empty, errEnrolledPolicyConfig
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return empty, errEnrolledPolicyConfig
	}
	if literal, err := netip.ParseAddr(host); err == nil {
		if !enrolledManagementAddress(literal) {
			return empty, errEnrolledPolicyConfig
		}
		return enrolledManagementTarget{host: host, port: uint16(number), addrs: []netip.Addr{literal}}, nil
	}
	if !enrolledManagementHostname(host) {
		return empty, errEnrolledPolicyConfig
	}
	resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(resolved) == 0 {
		return empty, errEnrolledPolicyConfig
	}
	addrs := make([]netip.Addr, 0, len(resolved))
	for _, address := range resolved {
		address = address.Unmap()
		if !enrolledManagementAddress(address) || slices.Contains(addrs, address) {
			continue
		}
		addrs = append(addrs, address)
	}
	if len(addrs) == 0 {
		return empty, errEnrolledPolicyConfig
	}
	return enrolledManagementTarget{host: host, port: uint16(number), addrs: addrs}, nil
}

// enrolledManagementAddress accepts every unicast address a node may use to
// reach the control plane, including loopback and private ranges. Unspecified,
// multicast and IPv4-mapped addresses stay rejected.
func enrolledManagementAddress(address netip.Addr) bool {
	return address.IsValid() && address.Zone() == "" && !address.Is4In6() &&
		!address.IsUnspecified() && !address.IsMulticast() &&
		(address.IsLoopback() || address.IsPrivate() || address.IsGlobalUnicast())
}

func enrolledManagementHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
			if c == '-' && (i == 0 || i == len(label)-1) {
				return false
			}
		}
	}
	return true
}

func discoverEnrolledManagementConnection(ctx context.Context, state localEnrollmentState, credential *v1.NodeCredential) (enrolledManagementConnection, error) {
	var empty enrolledManagementConnection
	target, err := resolveEnrolledManagementTarget(ctx, credential.GetInventoryEndpoint())
	if err != nil || state.CAPEM == "" {
		return empty, errEnrolledPolicyConfig
	}
	origin, err := enrollmentOrigin(state.Controller)
	if err != nil {
		return empty, err
	}
	cert, err := state.transportCertificate(credential, state.TLSPrivateKey)
	if err != nil {
		return empty, err
	}
	roots, err := state.roots()
	if err != nil {
		return empty, err
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: origin.Hostname(), RootCAs: roots, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"},
	}}
	// Dial the addresses resolved above instead of the name, so a second lookup
	// cannot pick an address the first one filtered out. TLS still verifies the
	// controller name, not the inventory host.
	var connection net.Conn
	for _, address := range target.addrs {
		connection, err = dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(address, target.port).String())
		if err == nil {
			break
		}
	}
	if err != nil {
		return empty, fmt.Errorf("verify enrolled management endpoint: %w", err)
	}
	defer connection.Close()
	local, localErr := netip.ParseAddrPort(connection.LocalAddr().String())
	remote, remoteErr := netip.ParseAddrPort(connection.RemoteAddr().String())
	observed := connection.(*tls.Conn).ConnectionState()
	if localErr != nil || remoteErr != nil || !target.contains(remote) || len(observed.VerifiedChains) == 0 || observed.NegotiatedProtocol != "h2" {
		return empty, errEnrolledPolicyConfig
	}
	peer := sha256.Sum256(observed.VerifiedChains[0][0].RawSubjectPublicKeyInfo)
	return enrolledManagementConnection{source: local.Addr(), endpoint: remote, name: origin.Hostname(),
		peerDigest: hex.EncodeToString(peer[:]), certificate: &cert}, nil
}

// enrolledManagementEndpointBound reports whether a stored management endpoint
// still belongs to the credential's inventory endpoint. A literal host must
// match exactly. For a DNS name the stored address was checked against the
// resolution at discovery time; if DNS is unavailable now, the endpoint is
// kept as long as it is a valid management address on the same port, because
// every connection still pins the controller CA, TLS name and peer key. A
// successful lookup that no longer contains the address rejects it so the
// node rediscovers the path.
func enrolledManagementEndpointBound(raw string, endpoint netip.AddrPort) bool {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		target, err := resolveEnrolledManagementTarget(context.Background(), raw)
		return err == nil && target.contains(endpoint)
	}
	if !enrolledManagementHostname(host) || port != strconv.FormatUint(uint64(endpoint.Port()), 10) ||
		!enrolledManagementAddress(endpoint.Addr()) {
		return false
	}
	probe, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resolved, err := net.DefaultResolver.LookupNetIP(probe, "ip", host)
	if err != nil {
		return true
	}
	for _, address := range resolved {
		if address.Unmap() == endpoint.Addr() {
			return true
		}
	}
	return false
}
