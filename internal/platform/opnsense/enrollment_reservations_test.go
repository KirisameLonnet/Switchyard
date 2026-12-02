package opnsense

import (
	"net/netip"
	"strings"
	"testing"
)

func TestEnrollmentReservationsIdentifyOnlyBlankNativePolicy(t *testing.T) {
	const row = `<rule uuid="71905adc-45c0-421e-9241-e9b7d8c18bf1">
<description>switchyard:company:lease</description><sequence>1000</sequence><enabled>0</enabled>
<action>block</action><quick>1</quick><interface>lan</interface><interfacenot>0</interfacenot>
<direction>in</direction><ipprotocol>inet</ipprotocol><protocol>any</protocol><source_net>192.0.2.4/32</source_net>
<source_not>0</source_not><destination_net>any</destination_net><destination_not>0</destination_not><statetype>none</statetype></rule>`
	const gateway = `<gateway_item><name>WAN</name><interface>wan</interface><gateway>198.51.100.1</gateway><ipprotocol>inet</ipprotocol><disabled>0</disabled></gateway_item>`
	const duplicate = `<gateway_item><name>WAN</name><interface>wan</interface><gateway>198.51.100.1</gateway><ipprotocol>inet</ipprotocol><disabled>1</disabled></gateway_item>`
	inputs := func(rows, gateways string) []byte {
		return []byte(`<opnsense><OPNsense><Firewall><Filter><rules>` + rows + `</rules></Filter></Firewall><Gateways>` + gateways + `</Gateways></OPNsense></opnsense>`)
	}
	interfaces := []InventoryDeclaration{{ConfigurationID: "interfaces/wan", Device: "vtnet0"}}
	anchor, exits, err := parseEnrollmentReservations(inputs(row, gateway), interfaces)
	if err != nil || anchor.Lease.ID != "company" || anchor.InterfaceKey != "lan" || anchor.Source != netip.MustParsePrefix("192.0.2.4/32") || len(exits) != 1 || exits[0].Device != "vtnet0" {
		t.Fatalf("unexpected native reservations: %+v %+v %v", anchor, exits, err)
	}
	if _, exits, err := parseEnrollmentReservations(inputs(row, gateway+duplicate), interfaces); err != nil || len(exits) != 0 {
		t.Fatalf("an ambiguous gateway must not be offered: %+v %v", exits, err)
	}
	for name, rows := range map[string]string{
		"enabled":             strings.Replace(row, "<enabled>0", "<enabled>1", 1),
		"second owned lease":  row + row,
		"existing owned rule": row + strings.Replace(row, "company:lease", "company:policy", 1),
		"foreign attribute":   strings.Replace(row, `<rule uuid=`, `<rule extra="1" uuid=`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := parseEnrollmentReservations(inputs(rows, gateway), interfaces); err == nil {
				t.Fatal("accepted a non-neutral physical reservation")
			}
		})
	}
}
