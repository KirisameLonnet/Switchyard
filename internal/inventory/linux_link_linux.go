package inventory

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	maxLinuxLinkMessages      = 4096
	maxLinuxLinkMessageBytes  = 64 << 10
	maxLinuxLinkSnapshotBytes = 4 << 20
	linuxLinkHeaderBytes      = 16
)

var errLinuxLinkSnapshot = errors.New("invalid offline Linux link snapshot")

// LinuxLinkByteOrder describes the originating Linux ABI, not a property that
// can be inferred from the message. Only the current host's order is accepted.
type LinuxLinkByteOrder string

const (
	LinuxLinkLittleEndian LinuxLinkByteOrder = "little"
	LinuxLinkBigEndian    LinuxLinkByteOrder = "big"
)

// LinuxLinkObservation is an untrusted, partial observation of one ifinfomsg.
// IfIndex is transient, not a stable resource identity. NativeDescription is
// the kernel ifalias, not a Switchyard management alias. Nil and "unknown"
// values must not be treated as absent resources or negative observations.
// Diagnostics disclose neither raw attributes nor hardware addresses.
type LinuxLinkObservation struct {
	IfIndex           uint32
	NativeName        *string
	NativeDescription *string
	MTU               *uint32
	Carrier           string
	OperationalState  string
	Kind              *string
	Diagnostics       []string
}

// DecodeLinuxLinkMessages decodes bounded ifinfomsg bodies (not nlmsghdrs).
// The caller must not mutate inputs during the call. It never opens sockets or
// accesses the host network. Bytes are caller assertions: a result says
// nothing about the provenance, authenticity, completeness, freshness, scope,
// stable identity, capabilities or ownership of any observation.
func DecodeLinuxLinkMessages(order LinuxLinkByteOrder, messages [][]byte) ([]LinuxLinkObservation, error) {
	if order != hostLinuxLinkByteOrder() || len(messages) > maxLinuxLinkMessages {
		return nil, errLinuxLinkSnapshot
	}
	total := 0
	result := make([]LinuxLinkObservation, 0, len(messages))
	seen := make(map[uint32]bool, len(messages))
	for _, message := range messages {
		if len(message) < linuxLinkHeaderBytes || len(message) > maxLinuxLinkMessageBytes || len(message) > maxLinuxLinkSnapshotBytes-total {
			return nil, errLinuxLinkSnapshot
		}
		total += len(message)
		item, err := decodeLinuxLink(message)
		if err != nil || seen[item.IfIndex] {
			return nil, errLinuxLinkSnapshot
		}
		seen[item.IfIndex] = true
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].IfIndex < result[j].IfIndex })
	return result, nil
}

func hostLinuxLinkByteOrder() LinuxLinkByteOrder {
	if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
		return LinuxLinkLittleEndian
	}
	return LinuxLinkBigEndian
}

// parseLinuxAttributes uses the library's framing decoder, checks its error
// and rejects zero-length headers or absent alignment padding. It preserves
// unrecognized attributes for the caller to mark as unknown.
func parseLinuxAttributes(data []byte) ([]netlink.Attribute, error) {
	decoder, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return nil, errLinuxLinkSnapshot
	}
	attrs := make([]netlink.Attribute, 0, decoder.Len())
	count := 0
	for decoder.Next() {
		count++
		attrs = append(attrs, netlink.Attribute{Type: decoder.Type() | decoder.TypeFlags(), Data: decoder.Bytes()})
	}
	if decoder.Err() != nil || count != decoder.Len() {
		return nil, errLinuxLinkSnapshot
	}
	canonical, err := netlink.MarshalAttributes(attrs)
	if err != nil || len(canonical) != len(data) {
		return nil, errLinuxLinkSnapshot
	}
	return attrs, nil
}

func decodeLinuxLink(data []byte) (LinuxLinkObservation, error) {
	if data[0] != 0 || data[1] != 0 {
		return LinuxLinkObservation{}, errLinuxLinkSnapshot
	}
	attrs, err := parseLinuxAttributes(data[linuxLinkHeaderBytes:])
	if err != nil {
		return LinuxLinkObservation{}, err
	}
	diagnostics := map[string]bool{}
	// Keep only interpreted, strictly validated attributes before handing the
	// body to rtnetlink: its v1.4.2 decoder ignores unknown attributes and does
	// not propagate every attribute decoder error.
	byType := map[uint16][]netlink.Attribute{}
	for _, attr := range attrs {
		typ := attr.Type & ^(netlink.Nested | netlink.NetByteOrder)
		switch typ {
		case unix.IFLA_IFNAME, unix.IFLA_IFALIAS, unix.IFLA_MTU, unix.IFLA_CARRIER, unix.IFLA_OPERSTATE, unix.IFLA_LINKINFO:
			byType[typ] = append(byType[typ], attr)
		default:
			diagnostics["unrecognized-attribute"] = true
		}
	}
	selected := make([]netlink.Attribute, 0, 6)
	unique := func(typ uint16, label string) *netlink.Attribute {
		items := byType[typ]
		if len(items) == 0 {
			diagnostics["missing-"+label] = true
			return nil
		}
		if len(items) != 1 {
			diagnostics["duplicate-"+label] = true
			return nil
		}
		if items[0].Type&(netlink.Nested|netlink.NetByteOrder) != 0 && !(typ == unix.IFLA_LINKINFO && items[0].Type&(netlink.Nested|netlink.NetByteOrder) == netlink.Nested) {
			diagnostics["unsupported-"+label] = true
			return nil
		}
		return &items[0]
	}
	name := unique(unix.IFLA_IFNAME, "name")
	if name != nil {
		if !validLinuxCString(name.Data, 15, false) {
			diagnostics["invalid-name"] = true
			name = nil
		} else {
			selected = append(selected, *name)
		}
	}
	mtu := unique(unix.IFLA_MTU, "mtu")
	if mtu != nil {
		if len(mtu.Data) != 4 || binary.NativeEndian.Uint32(mtu.Data) == 0 {
			diagnostics["invalid-mtu"] = true
			mtu = nil
		} else {
			selected = append(selected, *mtu)
		}
	}
	carrier := unique(unix.IFLA_CARRIER, "carrier")
	if carrier != nil {
		if len(carrier.Data) != 1 || carrier.Data[0] > 1 {
			diagnostics["invalid-carrier"] = true
			carrier = nil
		} else {
			selected = append(selected, *carrier)
		}
	}
	oper := unique(unix.IFLA_OPERSTATE, "operational-state")
	if oper != nil {
		if len(oper.Data) != 1 || oper.Data[0] > uint8(rtnetlink.OperStateUp) {
			diagnostics["invalid-operational-state"] = true
			oper = nil
		} else {
			selected = append(selected, *oper)
		}
	}
	alias := unique(unix.IFLA_IFALIAS, "native-description")
	if alias != nil {
		if !validLinuxCString(alias.Data, 256, true) {
			diagnostics["invalid-native-description"] = true
			alias = nil
		} else {
			selected = append(selected, *alias)
		}
	}
	info := unique(unix.IFLA_LINKINFO, "kind")
	kindPresent := false
	if info != nil {
		inner, err := parseLinuxAttributes(info.Data)
		if err != nil {
			return LinuxLinkObservation{}, errLinuxLinkSnapshot
		}
		var kinds []netlink.Attribute
		for _, attr := range inner {
			if attr.Type & ^(netlink.Nested|netlink.NetByteOrder) == unix.IFLA_INFO_KIND {
				kinds = append(kinds, attr)
			} else {
				diagnostics["unrecognized-link-info"] = true
			}
		}
		switch {
		case len(kinds) == 0:
			diagnostics["missing-kind"] = true
		case len(kinds) > 1:
			diagnostics["duplicate-kind"] = true
		case kinds[0].Type&(netlink.Nested|netlink.NetByteOrder) != 0:
			diagnostics["unsupported-kind"] = true
		case !validLinuxCString(kinds[0].Data, 128, false):
			diagnostics["invalid-kind"] = true
		default:
			innerBytes, err := netlink.MarshalAttributes(kinds)
			if err != nil {
				return LinuxLinkObservation{}, errLinuxLinkSnapshot
			}
			selected = append(selected, netlink.Attribute{Type: unix.IFLA_LINKINFO, Data: innerBytes})
			kindPresent = true
		}
	}
	encoded, err := netlink.MarshalAttributes(selected)
	if err != nil {
		return LinuxLinkObservation{}, errLinuxLinkSnapshot
	}
	body := append(bytes.Clone(data[:linuxLinkHeaderBytes]), encoded...)
	var parsed rtnetlink.LinkMessage
	if err := parsed.UnmarshalBinary(body); err != nil || parsed.Index == 0 || parsed.Index > math.MaxInt32 {
		return LinuxLinkObservation{}, errLinuxLinkSnapshot
	}
	item := LinuxLinkObservation{IfIndex: parsed.Index, Carrier: "unknown", OperationalState: "unknown"}
	if parsed.Attributes != nil {
		a := parsed.Attributes
		if name != nil {
			value := a.Name
			item.NativeName = &value
		}
		if mtu != nil {
			value := a.MTU
			item.MTU = &value
		}
		if alias != nil {
			value := *a.Alias
			item.NativeDescription = &value
		}
		if carrier != nil && a.Carrier != nil {
			if *a.Carrier == 1 {
				item.Carrier = "up"
			} else {
				item.Carrier = "down"
			}
		}
		if oper != nil {
			item.OperationalState = linuxOperationalState(a.OperationalState)
		}
		if kindPresent && a.Info != nil {
			value := a.Info.Kind
			item.Kind = &value
		}
	}
	for diagnostic := range diagnostics {
		item.Diagnostics = append(item.Diagnostics, diagnostic)
	}
	sort.Strings(item.Diagnostics)
	return item, nil
}

func validLinuxCString(data []byte, limit int, allowEmpty bool) bool {
	if len(data) == 0 || len(data) > limit+1 || data[len(data)-1] != 0 {
		return false
	}
	value := data[:len(data)-1]
	if (!allowEmpty && len(value) == 0) || bytes.IndexByte(value, 0) >= 0 || !utf8.Valid(value) {
		return false
	}
	return !strings.ContainsFunc(string(value), unicode.IsControl)
}

func linuxOperationalState(state rtnetlink.OperationalState) string {
	switch state {
	case rtnetlink.OperStateNotPresent:
		return "not-present"
	case rtnetlink.OperStateDown:
		return "down"
	case rtnetlink.OperStateLowerLayerDown:
		return "lower-layer-down"
	case rtnetlink.OperStateTesting:
		return "testing"
	case rtnetlink.OperStateDormant:
		return "dormant"
	case rtnetlink.OperStateUp:
		return "up"
	default:
		return "unknown"
	}
}
