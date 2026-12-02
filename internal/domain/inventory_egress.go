package domain

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
)

// InventoryEgressPath is an existing native default route or a configured next hop with a verified local route. It
// identifies an existing interface and optional next hop, without proving
// reachability, policy selection, tunneling type or an installation lease.
type InventoryEgressPath struct {
	Family       string  `json:"family"`
	NativeDevice string  `json:"nativeDevice"`
	Gateway      string  `json:"gateway,omitempty"`
	RoutingTable uint32  `json:"routingTable"`
	Metric       *uint32 `json:"metric,omitempty"`
}

// InventoryEgressSelection is an explicit selection of one or two paths
// from the same confirmed interface. The digest pins the observed snapshot.
type InventoryEgressSelection struct {
	Interface            InventoryInterfaceReference `json:"interface"`
	ObservationSHA256    string                      `json:"observationSha256"`
	ConfirmationRevision uint64                      `json:"confirmationRevision,string"`
	PathIDs              []string                    `json:"pathIds"`
}

func (s InventoryEgressSelection) Valid() bool {
	if !s.Interface.Valid() || !inventoryDigest(s.ObservationSHA256) || s.ConfirmationRevision == 0 || len(s.PathIDs) == 0 || len(s.PathIDs) > 2 {
		return false
	}
	for i, id := range s.PathIDs {
		if !inventoryDigest(id) || i > 0 && s.PathIDs[i-1] == id {
			return false
		}
	}
	return true
}

type InventoryEgressSelectionProof struct {
	Selection             InventoryEgressSelection `json:"selection"`
	ObservedAt            string                   `json:"observedAt"`
	NativeName            string                   `json:"nativeName"`
	NativeConfigurationID string                   `json:"nativeConfigurationId,omitempty"`
	Paths                 []InventoryEgressPath    `json:"paths"`
}

func (p InventoryEgressPath) Valid() bool {
	if p.Family != "ipv4" && p.Family != "ipv6" || !inventoryID(p.NativeDevice) {
		return false
	}
	if p.Gateway == "" {
		return true
	}
	addr, err := netip.ParseAddr(p.Gateway)
	return err == nil && addr.String() == p.Gateway && addr.Zone() == "" && !addr.Is4In6() && addr.Is4() == (p.Family == "ipv4") &&
		(addr.IsGlobalUnicast() || addr.Is6() && addr.IsLinkLocalUnicast())
}

func CompareInventoryEgressPaths(a, b InventoryEgressPath) int {
	none := a.Metric == nil || b.Metric == nil
	metrics := 0
	if none {
		switch {
		case a.Metric == nil && b.Metric != nil:
			metrics = -1
		case a.Metric != nil:
			metrics = 1
		}
	} else {
		metrics = cmp.Compare(*a.Metric, *b.Metric)
	}
	return cmp.Or(cmp.Compare(a.Family, b.Family), cmp.Compare(a.RoutingTable, b.RoutingTable), metrics,
		cmp.Compare(a.NativeDevice, b.NativeDevice), cmp.Compare(a.Gateway, b.Gateway))
}

func (p InventoryEgressPath) ObservationID(ref InventoryInterfaceReference) string {
	raw, _ := json.Marshal(struct {
		Reference InventoryInterfaceReference `json:"interface"`
		Path      InventoryEgressPath         `json:"path"`
	}{ref, p})
	sum := sha256.Sum256(append([]byte("switchyard.inventory-egress-path.v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

func (i InventoryInterface) validEgressPaths() bool {
	if len(i.EgressPaths) > 64 {
		return false
	}
	for index, path := range i.EgressPaths {
		if !path.Valid() || !slices.Contains(i.AddressFamilies, path.Family) || index > 0 && CompareInventoryEgressPaths(i.EgressPaths[index-1], path) >= 0 {
			return false
		}
	}
	return true
}

func (i InventoryInterface) egressPathsMatchSource(source InventorySourceKind) bool {
	for _, path := range i.EgressPaths {
		switch source {
		case InventoryLinuxNetlink:
			if path.RoutingTable == 0 || path.NativeDevice != i.NativeName {
				return false
			}
		case InventoryOpenWrtNetifd:
			if path.RoutingTable == 0 || i.NativeConfigID == "" {
				return false
			}
		case InventoryOPNsenseConfigd:
			if path.RoutingTable != 0 || path.Metric != nil || i.NativeConfigID == "" || path.NativeDevice != i.NativeName {
				return false
			}
		default:
			return false
		}
	}
	return true
}
