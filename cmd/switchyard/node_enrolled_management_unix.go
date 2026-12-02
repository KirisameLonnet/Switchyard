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

func discoverEnrolledManagementConnection(ctx context.Context, state localEnrollmentState, credential *v1.NodeCredential) (enrolledManagementConnection, error) {
	var empty enrolledManagementConnection
	endpoint, err := netip.ParseAddrPort(credential.GetInventoryEndpoint())
	if err != nil || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().Is4In6() || state.CAPEM == "" {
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
	connection, err := dialer.DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return empty, fmt.Errorf("verify enrolled management endpoint: %w", err)
	}
	defer connection.Close()
	local, localErr := netip.ParseAddrPort(connection.LocalAddr().String())
	remote, remoteErr := netip.ParseAddrPort(connection.RemoteAddr().String())
	observed := connection.(*tls.Conn).ConnectionState()
	if localErr != nil || remoteErr != nil || remote != endpoint || len(observed.VerifiedChains) == 0 || observed.NegotiatedProtocol != "h2" {
		return empty, errEnrolledPolicyConfig
	}
	peer := sha256.Sum256(observed.VerifiedChains[0][0].RawSubjectPublicKeyInfo)
	return enrolledManagementConnection{source: local.Addr(), endpoint: endpoint, name: origin.Hostname(),
		peerDigest: hex.EncodeToString(peer[:]), certificate: &cert}, nil
}
