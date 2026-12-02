package opnsense

import (
	"encoding/xml"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type EnrollmentPolicyAnchor struct {
	Lease        domain.OPNsensePolicyLease
	InterfaceKey string
	Source       netip.Prefix
}

type enrollmentPolicyRow struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Body    string     `xml:",innerxml"`
}

func parseEnrollmentReservations(raw []byte, interfaces []InventoryDeclaration) (EnrollmentPolicyAnchor, []domain.OPNsenseGateway, error) {
	var empty EnrollmentPolicyAnchor
	var config struct {
		Rows     []enrollmentPolicyRow      `xml:"OPNsense>Firewall>Filter>rules>rule"`
		Gateways []declaredInventoryGateway `xml:"OPNsense>Gateways>gateway_item"`
	}
	if xml.Unmarshal(raw, &config) != nil || len(config.Gateways) > 32 {
		return empty, nil, ErrInventory
	}
	var anchor EnrollmentPolicyAnchor
	for _, row := range config.Rows {
		var fields struct {
			Description string `xml:"description"`
			Sequence    string `xml:"sequence"`
			Ingress     string `xml:"interface"`
			Source      string `xml:"source_net"`
		}
		encoded, err := xml.Marshal(row)
		if err != nil || xml.Unmarshal(encoded, &fields) != nil {
			return empty, nil, ErrInventory
		}
		name, named := strings.CutPrefix(fields.Description, "switchyard:")
		if !named {
			continue
		}
		lease, isAnchor := strings.CutSuffix(name, ":lease")
		if !isAnchor || anchor.Lease.ID != "" || len(row.Attrs) != 1 || row.Attrs[0].Name != (xml.Name{Local: "uuid"}) {
			return empty, nil, ErrInventory
		}
		sequence, numberErr := strconv.ParseUint(fields.Sequence, 10, 32)
		source, sourceErr := netip.ParsePrefix(fields.Source)
		identity := domain.OPNsenseRuleLease{UUID: row.Attrs[0].Value, Lease: lease}
		value := domain.OPNsensePolicyLease{ID: lease, AnchorUUID: identity.UUID, Sequence: uint32(sequence)}
		if !identity.Valid() || numberErr != nil || sourceErr != nil || !compiler.NeutralOPNsenseDevicePolicyAnchor(value, []string{string(encoded)}) {
			return empty, nil, ErrInventory
		}
		anchor = EnrollmentPolicyAnchor{Lease: value, InterfaceKey: fields.Ingress, Source: source}
	}
	if anchor.Lease.ID == "" {
		return empty, nil, ErrInventory
	}
	devices := make(map[string]string, len(interfaces))
	for _, row := range interfaces {
		devices[strings.TrimPrefix(row.ConfigurationID, "interfaces/")] = row.Device
	}
	counts := make(map[string]int, len(config.Gateways))
	for _, gateway := range config.Gateways {
		counts[gateway.Name]++
	}
	var gateways []domain.OPNsenseGateway
	for _, gateway := range config.Gateways {
		device := devices[gateway.Interface]
		address, err := netip.ParseAddr(gateway.Address)
		if counts[gateway.Name] != 1 || !validGateway(gateway.Name) || !validGateway(gateway.Interface) || !validGateway(device) ||
			err != nil || address.Is4In6() || address.Zone() != "" || !(address.IsGlobalUnicast() || address.IsLinkLocalUnicast()) ||
			(gateway.Disabled != "" && gateway.Disabled != "0") ||
			(gateway.Family != "inet" || !address.Is4()) && (gateway.Family != "inet6" || !address.Is6()) {
			continue
		}
		gateways = append(gateways, domain.OPNsenseGateway{Name: gateway.Name, InterfaceKey: gateway.Interface, Device: device, NextHop: address})
	}
	slices.SortFunc(gateways, func(a, b domain.OPNsenseGateway) int { return strings.Compare(a.Name, b.Name) })
	return anchor, gateways, nil
}
