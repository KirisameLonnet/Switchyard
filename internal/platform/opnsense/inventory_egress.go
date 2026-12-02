package opnsense

import (
	"encoding/xml"
	"net/netip"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

func observedInventoryDefault(entries []fibRouteEntry, family string) (domain.InventoryEgressPath, bool) {
	var found *fibRouteEntry
	for i := range entries {
		entry := &entries[i]
		if entry.Destination != "default" {
			continue
		}
		if found != nil {
			return domain.InventoryEgressPath{}, false
		}
		found = entry
	}
	if found == nil || !validGateway(found.Device) || len(found.Group) != 0 || !strings.ContainsRune(found.Flags, 'U') || strings.ContainsAny(found.Flags, "BR") {
		return domain.InventoryEgressPath{}, false
	}
	path := domain.InventoryEgressPath{Family: family, NativeDevice: found.Device}
	if strings.ContainsRune(found.Flags, 'G') {
		gateway, err := routeAddress(found.Gateway, found.Device)
		if err != nil {
			return domain.InventoryEgressPath{}, false
		}
		path.Gateway = gateway.String()
	} else if !strings.HasPrefix(found.Gateway, "link#") {
		return domain.InventoryEgressPath{}, false
	}
	return path, path.Valid()
}

type declaredInventoryGateway struct {
	Name      string `xml:"name"`
	Interface string `xml:"interface"`
	Address   string `xml:"gateway"`
	Family    string `xml:"ipprotocol"`
	Disabled  string `xml:"disabled"`
}

func declaredInventoryGateways(raw []byte, declarations []InventoryDeclaration) []domain.InventoryEgressPath {
	var candidate struct {
		Legacy  []declaredInventoryGateway `xml:"gateways>gateway_item"`
		Current []declaredInventoryGateway `xml:"OPNsense>Gateways>gateway_item"`
	}
	if xml.Unmarshal(raw, &candidate) != nil || len(candidate.Legacy)+len(candidate.Current) > 32 {
		return nil
	}
	devices := map[string]string{}
	for _, entry := range declarations {
		devices[strings.TrimPrefix(entry.ConfigurationID, "interfaces/")] = entry.Device
	}
	known := map[string]domain.InventoryEgressPath{}
	rejected := map[string]bool{}
	for _, entry := range append(candidate.Current, candidate.Legacy...) {
		device := devices[entry.Interface]
		address, err := netip.ParseAddr(entry.Address)
		if device == "" || !validGateway(entry.Name) || err != nil || address.Is4In6() ||
			(entry.Disabled != "" && entry.Disabled != "0") ||
			(entry.Family != "inet" || !address.Is4()) && (entry.Family != "inet6" || !address.Is6()) {
			continue
		}
		family := "ipv4"
		if address.Is6() {
			family = "ipv6"
			if address.Zone() != "" && (!address.IsLinkLocalUnicast() || address.Zone() != device) {
				continue
			}
			address = address.WithZone("")
		}
		path := domain.InventoryEgressPath{Family: family, NativeDevice: device, Gateway: address.String()}
		if !path.Valid() {
			continue
		}
		if previous, found := known[entry.Name]; found && previous != path {
			rejected[entry.Name] = true
		}
		known[entry.Name] = path
	}
	var result []domain.InventoryEgressPath
	for name, path := range known {
		if !rejected[name] {
			result = append(result, path)
		}
	}
	slices.SortFunc(result, domain.CompareInventoryEgressPaths)
	return slices.CompactFunc(result, func(left, right domain.InventoryEgressPath) bool {
		return domain.CompareInventoryEgressPaths(left, right) == 0
	})
}
