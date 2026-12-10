package main

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/openwrt"
)

func TestEnrolledOpenWrtIPv6IngressUsesKnownLANClientAndOnLinkReply(t *testing.T) {
	lan := enrolledOpenWrtLink{device: &net.Interface{Name: "br-lan"}, v6: []netip.Prefix{netip.MustParsePrefix("fd00:10::1/64")}}
	clients := []inventory.ClientCandidate{{Interface: "lan", Client: domain.InventoryClient{
		Kind: "lan", State: "observed", Visibility: domain.SubjectIndividual, Sources: []string{"dhcp-v4"}, LocalKey: "02:00:00:00:00:01",
	}}}
	neighbors := []inventory.ClientEvidence{
		{Interface: "br-lan", Address: "fd00:10::11", MAC: "02:00:00:00:00:01"},
		{Interface: "br-lan", Address: "fd00:10::12", MAC: "02:00:00:00:00:02"},
		{Interface: "other", Address: "fd00:10::13", MAC: "02:00:00:00:00:01"},
		{Interface: "br-lan", Address: "fd00:11::11", MAC: "02:00:00:00:00:01"},
	}
	prefix, sources, err := enrolledOpenWrtIPv6Ingress("lan", lan, clients, neighbors)
	if err != nil || prefix != netip.MustParsePrefix("fd00:10::/64") || len(sources) != 1 || sources[0].Source != netip.MustParsePrefix("fd00:10::11/128") {
		t.Fatalf("IPv6 ingress: %v %+v %v", prefix, sources, err)
	}
	if _, _, err := enrolledOpenWrtIPv6Ingress("lan", lan, clients, neighbors[1:]); err == nil {
		t.Fatal("accepted an IPv6 reservation without a known, on-link LAN client")
	}
	conflict := neighbors[0]
	conflict.MAC = "02:00:00:00:00:02"
	if _, _, err := enrolledOpenWrtIPv6Ingress("lan", lan, clients, append(neighbors, conflict)); err == nil {
		t.Fatal("accepted two owners for the same IPv6 address")
	}
}

func TestDiscoverEnrolledManagementTreatsLoopbackAsLocalPath(t *testing.T) {
	caCert, caKey, caPEM := enrolledTestCA(t)
	server := enrolledTestServerCertificate(t, caCert, caKey, []string{"controller.test"})
	client := enrolledTestClientCertificate(t, caCert, caKey)
	listener := enrolledTestTLSListener(t, server, caPEM)
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	state := localEnrollmentState{Controller: "https://controller.test", CAPEM: string(caPEM), TLSPrivateKey: client.key}
	credential := &v1.NodeCredential{CertificatePem: string(client.pem), InventoryEndpoint: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}

	management, err := discoverEnrolledManagement(context.Background(), state, credential, nil)
	if err != nil {
		t.Fatalf("loopback management path: %v", err)
	}
	if management.Network != openwrt.ManagementLoopbackNetwork || !management.Source.IsLoopback() ||
		!management.Endpoint.Addr().IsLoopback() || management.TLSName != "controller.test" {
		t.Fatalf("loopback management path: %+v", management)
	}
	if _, err := openwrt.ObserveManagementPath(context.Background(), management, "br-lan"); err != nil {
		t.Fatalf("loopback path was not accepted as local: %v", err)
	}
}
