package domain

import (
	"encoding/json"
	"errors"
	"net/netip"
)

// Native lease payloads are pure frozen protocol data, shared by compilation
// and platform adapters. They perform no network, file or command operations.
var ErrNativeRouteScope = errors.New("route inspection namespace or interface does not match")

// NativeDestinationBound distinguishes an omitted bound from malformed JSON.
type NativeDestinationBound struct{ netip.Addr }

func (end *NativeDestinationBound) UnmarshalJSON(raw []byte) error {
	var address netip.Addr
	if json.Unmarshal(raw, &address) != nil || !address.IsValid() {
		return ErrNativeRouteScope
	}
	end.Addr = address
	return nil
}

type NativeRoutePacket struct {
	Source          netip.Addr             `json:"source"`
	Destination     netip.Addr             `json:"destination"`
	DestinationLast NativeDestinationBound `json:"destinationLast,omitzero"`
	DeviceRoute     bool                   `json:"deviceRoute,omitempty"`
	Gateway         netip.Addr             `json:"gateway"`
}

// Lease is loaded from trusted node configuration. One sample from each
// represented address family is checked against the same logical egress.
type NativeRouteLease struct {
	Device           uint64                 `json:"namespaceDevice"`
	Inode            uint64                 `json:"namespaceInode"`
	Ingress          string                 `json:"ingress"`
	Egress           string                 `json:"egress"`
	Mark             uint32                 `json:"mark"`
	Mask             uint32                 `json:"mask"`
	Table            uint32                 `json:"table"`
	LookupPriority   uint32                 `json:"lookupPriority"`
	TerminalPriority uint32                 `json:"terminalPriority"`
	Packets          []NativeRoutePacket    `json:"packets"`
	WireGuard        *NativeDirectWireGuard `json:"wireGuard,omitempty"`
}

// DirectWireGuard pins the existing tunnel used by a device route.
type NativeDirectWireGuard struct {
	PeerDigest string         `json:"peerPublicKeySha256"`
	Endpoint   netip.AddrPort `json:"endpoint"`
	MTU        uint32         `json:"mtu"`
	Protocol   string         `json:"routeProtocol"`
}

type OpenWrtPathSections struct {
	Lookup   string `json:"lookup"`
	Terminal string `json:"terminal"`
	Route    string `json:"route"`
}

type OpenWrtReplyPrefixes struct {
	IPv4              netip.Prefix `json:"ipv4,omitzero"`
	IPv4Gateway       netip.Addr   `json:"ipv4Gateway,omitzero"`
	IPv4GatewayPrefix netip.Prefix `json:"ipv4GatewayPrefix,omitzero"`
	IPv6              netip.Prefix `json:"ipv6,omitzero"`
	IPv6Gateway       netip.Addr   `json:"ipv6Gateway,omitzero"`
	IPv6GatewayPrefix netip.Prefix `json:"ipv6GatewayPrefix,omitzero"`
}

type OpenWrtNativeRouteLease struct {
	Forward       OpenWrtForwardLease   `json:"forward"`
	EgressNetwork string                `json:"egressNetwork"`
	IPv4          *OpenWrtPathSections  `json:"ipv4,omitempty"`
	IPv6          *OpenWrtPathSections  `json:"ipv6,omitempty"`
	Native        NativeRouteLease      `json:"native"`
	Reply         *OpenWrtReplyPrefixes `json:"reply,omitempty"`
}

type OpenWrtPolicyRouteLease struct {
	IngressNetwork      string                  `json:"ingressNetwork"`
	Path                OpenWrtNativeRouteLease `json:"path"`
	VerifyFW4Forwarding bool                    `json:"verifyFw4Forwarding,omitempty"`
}

type OpenWrtPolicyCandidate struct {
	NamespaceDevice uint64                    `json:"namespaceDevice"`
	NamespaceInode  uint64                    `json:"namespaceInode"`
	Program         OpenWrtPolicyProgram      `json:"program"`
	Paths           []OpenWrtPolicyRouteLease `json:"paths"`
	PreviousDNS     *OpenWrtDNSPolicy         `json:"previousDns,omitempty"`
}

type OpenWrtPolicyPreparation struct {
	DNS                        *OpenWrtDNSPreparation   `json:"dns,omitempty"`
	OriginalDefinitions        []byte                   `json:"originalDefinitions"`
	PriorForwardDigest         string                   `json:"priorForwardSha256"`
	PriorClassifierDigest      string                   `json:"priorClassifierSha256"`
	SchemaVersion              string                   `json:"schemaVersion"`
	Candidate                  OpenWrtPolicyCandidate   `json:"candidate"`
	Expected                   OpenWrtForwardBlockPrior `json:"expected"`
	ClassifierJumpDigest       string                   `json:"classifierJumpSha256"`
	ClassifierDigest           string                   `json:"classifierSha256"`
	RoutingDigest              string                   `json:"routingSha256"`
	CandidateDefinitionsDigest string                   `json:"candidateDefinitionsSha256"`
	CandidateFW4Digest         string                   `json:"candidateFw4Sha256"`
}
