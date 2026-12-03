package inventory

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	maxLinuxRuleMessages      = 4096
	maxLinuxRuleMessageBytes  = 64 << 10
	maxLinuxRuleSnapshotBytes = 4 << 20
	linuxRuleHeaderBytes      = 12
)

var errLinuxRuleSnapshot = errors.New("invalid offline Linux rule snapshot")

// LinuxRuleByteOrder must describe the originating Linux ABI. Only this
// process's native order is supported; bytes do not authenticate their origin.
type LinuxRuleByteOrder string

const (
	LinuxRuleLittleEndian LinuxRuleByteOrder = "little"
	LinuxRuleBigEndian    LinuxRuleByteOrder = "big"
)

// LinuxRuleObservation is an untrusted partial decoding of one fib_rule_hdr.
// Unsupported means at least one selector, action or attribute was missing,
// ambiguous or not understood; callers must not use the rule as a complete
// semantic model. Pointers distinguish explicitly present zero from unknown.
// Protocol is the kernel's FRA_PROTOCOL metadata, not evidence of ownership or
// authenticity. The observation establishes no tenant, completeness or packet
// behavior.
type LinuxRuleObservation struct {
	SourcePrefix        netip.Prefix `json:",omitzero"`
	DestinationPrefix   netip.Prefix `json:",omitzero"`
	IngressInterface    string       `json:",omitempty"`
	Family              string
	Priority            *uint32
	Selector            string
	MarkValue, MarkMask *uint32
	Action              string
	Table               *uint32
	Protocol            *uint8
	Unsupported         bool
	Diagnostics         []string
}

// IsIngressLookup recognizes an exact positive input-interface selector.
func (r LinuxRuleObservation) IsIngressLookup() bool {
	return !r.Unsupported && r.Selector == "ingress" && r.IngressInterface != "" &&
		r.Priority != nil && r.Action == "lookup" && r.Table != nil
}

func (r LinuxRuleObservation) ExcludesIngress(name string) bool {
	return name != "" && r.IsIngressLookup() && r.IngressInterface != name
}

// DecodeLinuxRuleMessages consumes fib_rule_hdr bodies, not netlink headers.
// It preserves input order, including duplicate priorities. Caller-provided
// bytes are not authenticated or known complete, fresh, or from any namespace.
// The function opens no sockets and does not access or modify host networking.
// Inputs must not be mutated concurrently with decoding.
func DecodeLinuxRuleMessages(order LinuxRuleByteOrder, messages [][]byte) ([]LinuxRuleObservation, error) {
	if string(order) != string(hostLinuxLinkByteOrder()) || len(messages) > maxLinuxRuleMessages {
		return nil, errLinuxRuleSnapshot
	}
	out := make([]LinuxRuleObservation, 0, len(messages))
	total := 0
	for _, data := range messages {
		if len(data) < linuxRuleHeaderBytes || len(data) > maxLinuxRuleMessageBytes || len(data) > maxLinuxRuleSnapshotBytes-total {
			return nil, errLinuxRuleSnapshot
		}
		total += len(data)
		item, err := decodeLinuxRule(data)
		if err != nil {
			return nil, errLinuxRuleSnapshot
		}
		out = append(out, item)
	}
	return out, nil
}

func decodeLinuxRule(data []byte) (LinuxRuleObservation, error) {
	attrs, err := parseLinuxAttributes(data[linuxRuleHeaderBytes:])
	if err != nil {
		return LinuxRuleObservation{}, errLinuxRuleSnapshot
	}
	diagnostics := map[string]bool{}
	byType := map[uint16][]netlink.Attribute{}
	for _, a := range attrs {
		typ := a.Type & ^(netlink.Nested | netlink.NetByteOrder)
		switch typ {
		case unix.FRA_PRIORITY, unix.FRA_FWMARK, unix.FRA_FWMASK, unix.FRA_TABLE, unix.FRA_SUPPRESS_PREFIXLEN, unix.FRA_PROTOCOL, unix.FRA_SRC, unix.FRA_DST, unix.FRA_IIFNAME:
			byType[typ] = append(byType[typ], a)
		default:
			diagnostics["unsupported-attribute"] = true
		}
	}
	selected := make([]netlink.Attribute, 0, 6)
	read := func(typ uint16, label string, required bool, size int) *netlink.Attribute {
		values := byType[typ]
		if len(values) == 0 {
			if required {
				diagnostics["missing-"+label] = true
			}
			return nil
		}
		if len(values) != 1 {
			diagnostics["duplicate-"+label] = true
			return nil
		}
		a := values[0]
		if a.Type != typ {
			diagnostics["unsupported-"+label] = true
			return nil
		}
		if size >= 0 && len(a.Data) != size {
			diagnostics["invalid-"+label] = true
			return nil
		}
		selected = append(selected, a)
		return &a
	}
	priority := read(unix.FRA_PRIORITY, "priority", true, 4)
	mark := read(unix.FRA_FWMARK, "mark", false, 4)
	mask := read(unix.FRA_FWMASK, "mask", false, 4)
	table := read(unix.FRA_TABLE, "table", false, 4)
	suppress := read(unix.FRA_SUPPRESS_PREFIXLEN, "suppress-prefix", false, 4)
	protocol := read(unix.FRA_PROTOCOL, "protocol", false, 1)
	size := 4
	if data[0] == unix.AF_INET6 {
		size = 16
	}
	source := read(unix.FRA_SRC, "source", data[2] != 0, size)
	destination := read(unix.FRA_DST, "destination", data[1] != 0, size)
	ingress := read(unix.FRA_IIFNAME, "ingress", false, -1)
	if data[5] != 0 || data[6] != 0 {
		diagnostics["unsupported-reserved"] = true
	}
	if data[3] != 0 || binary.NativeEndian.Uint32(data[8:12]) != 0 {
		diagnostics["unsupported-header-semantics"] = true
	}

	encoded, err := netlink.MarshalAttributes(selected)
	if err != nil {
		return LinuxRuleObservation{}, errLinuxRuleSnapshot
	}
	var decoded rtnetlink.RuleMessage
	body := append(append([]byte(nil), data[:linuxRuleHeaderBytes]...), encoded...)
	if err = decoded.UnmarshalBinary(body); err != nil {
		return LinuxRuleObservation{}, errLinuxRuleSnapshot
	}
	result := LinuxRuleObservation{Family: "unknown", Selector: "unknown", Action: "unknown"}
	prefix := func(attribute *netlink.Attribute, bits byte, label string) netip.Prefix {
		if attribute == nil {
			return netip.Prefix{}
		}
		address, ok := netip.AddrFromSlice(attribute.Data)
		value := netip.PrefixFrom(address, int(bits))
		if !ok || !value.IsValid() || value != value.Masked() {
			diagnostics["invalid-"+label+"-prefix"] = true
			return netip.Prefix{}
		}
		return value
	}
	result.SourcePrefix = prefix(source, data[2], "source")
	result.DestinationPrefix = prefix(destination, data[1], "destination")
	switch decoded.Family {
	case unix.AF_INET:
		result.Family = "ipv4"
	case unix.AF_INET6:
		result.Family = "ipv6"
	default:
		diagnostics["unsupported-family"] = true
	}
	if priority != nil && decoded.Attributes != nil && decoded.Attributes.Priority != nil {
		n := *decoded.Attributes.Priority
		result.Priority = &n
	}
	if protocol != nil && decoded.Attributes != nil && decoded.Attributes.Protocol != nil {
		n := *decoded.Attributes.Protocol
		result.Protocol = &n
	}
	if suppress != nil && (decoded.Attributes == nil || decoded.Attributes.SuppressPrefixLen == nil || *decoded.Attributes.SuppressPrefixLen != math.MaxUint32) {
		diagnostics["active-suppress-prefix"] = true
	}
	markCount, maskCount := len(byType[unix.FRA_FWMARK]), len(byType[unix.FRA_FWMASK])
	switch {
	case markCount == 0 && maskCount == 0:
		result.Selector = "any"
	case mark != nil && mask != nil && decoded.Attributes != nil && decoded.Attributes.FwMark != nil && decoded.Attributes.FwMask != nil:
		value, bits := *decoded.Attributes.FwMark, *decoded.Attributes.FwMask
		if bits == 0 || value & ^bits != 0 {
			diagnostics["invalid-mark-selector"] = true
		} else {
			result.Selector = "mark"
			result.MarkValue = &value
			result.MarkMask = &bits
		}
	default:
		diagnostics["incomplete-mark-selector"] = true
	}
	if result.SourcePrefix.IsValid() || result.DestinationPrefix.IsValid() {
		if result.Selector == "any" {
			result.Selector = "address"
		} else if result.Selector == "mark" {
			result.Selector = "composite"
		}
	}
	if ingress != nil {
		raw := ingress.Data
		if n := len(raw); n < 2 || n > unix.IFNAMSIZ || raw[n-1] != 0 || !validRuleIngress(string(raw[:n-1])) {
			diagnostics["invalid-ingress"] = true
		} else if result.Selector != "any" {
			diagnostics["combined-ingress-selector"] = true
		} else {
			result.IngressInterface = string(raw[:len(raw)-1])
			result.Selector = "ingress"
		}
	}
	// RT_TABLE_COMPAT is the kernel header placeholder for an extended table
	// of at least 256. Other disagreements remain unknown.
	var tableID uint32
	tableKnown := true
	if len(byType[unix.FRA_TABLE]) > 0 {
		if table == nil || decoded.Attributes == nil || decoded.Attributes.Table == nil {
			tableKnown = false
		} else {
			tableID = *decoded.Attributes.Table
			if decoded.Table != 0 && uint32(decoded.Table) != tableID && !(decoded.Table == unix.RT_TABLE_COMPAT && tableID >= 256) {
				tableKnown = false
				diagnostics["conflicting-table"] = true
			}
		}
	} else {
		tableID = uint32(decoded.Table)
		// COMPAT may represent an extended table whose FRA_TABLE was lost;
		// without it, the header alone cannot resolve that ambiguity.
		if decoded.Table == unix.RT_TABLE_COMPAT {
			tableKnown = false
			diagnostics["ambiguous-compat-table"] = true
		}
	}
	switch decoded.Action {
	case unix.FR_ACT_TO_TBL:
		result.Action = "lookup"
		if !tableKnown || tableID == 0 {
			diagnostics["unknown-lookup-table"] = true
		} else {
			result.Table = &tableID
		}
	case unix.FR_ACT_UNREACHABLE, unix.FR_ACT_PROHIBIT:
		if decoded.Action == unix.FR_ACT_UNREACHABLE {
			result.Action = "unreachable"
		} else {
			result.Action = "prohibit"
		}
		if !tableKnown || tableID != 0 {
			diagnostics["unexpected-terminal-table"] = true
		}
	default:
		diagnostics["unsupported-action"] = true
	}
	result.Diagnostics = make([]string, 0, len(diagnostics))
	for diagnostic := range diagnostics {
		result.Diagnostics = append(result.Diagnostics, diagnostic)
	}
	sort.Strings(result.Diagnostics)
	result.Unsupported = len(result.Diagnostics) != 0
	return result, nil
}

func validRuleIngress(name string) bool {
	return name != "." && name != ".." && utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' || r == ':' || r == '+'
	})
}
