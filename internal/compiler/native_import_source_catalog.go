package compiler

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"switchyard/internal/domain"
)

const NativeImportSourceCatalogSchema = "switchyard.native-policy-source-catalog.v1"

type nativeSourceRow struct {
	selector string
	kind     string
	rules    []NativeImportCatalogRule
	copyable bool
}

func nativeSourceFingerprint(request NativeImportCatalogRequest, sourceDigest string) string {
	scope, _ := json.Marshal([5]string{request.TenantID, request.NodeID, request.NamespaceID, request.Format, sourceDigest})
	return policyDigest(append([]byte(NativeImportSourceCatalogSchema+"\x00"), scope...))
}

func nativeSourceRowID(fingerprint, selector string, position int) string {
	raw, _ := json.Marshal([3]string{fingerprint, selector, strconv.Itoa(position)})
	return policyDigest(append([]byte(NativeImportSourceCatalogSchema+"\x00"), raw...))
}

// inspectNativeImportSource returns fixed-shape rule summaries independent of
// ownership or mappings. Native labels, interface names, arbitrary strings,
// and endpoint credentials are never emitted as source-catalogue facts.
func inspectNativeImportSource(request NativeImportCatalogRequest, raw []byte) (NativeImportCatalog, map[string]string, error) {
	var empty NativeImportCatalog
	if !validNativeCatalogRequest(request) || len(raw) == 0 || len(raw) > MaxNativeImportBytes || !utf8.Valid(raw) {
		return empty, nil, ErrNativeImport
	}
	var rows []nativeSourceRow
	var err error
	switch request.Format {
	case "uci-network.v1":
		rows, err = nativeUCISourceRows(raw)
	case "opnsense-filter.v1":
		rows, err = nativePFSourceRows(raw)
	case "bird-static.v1":
		rows, err = nativeBIRDSourceRows(raw)
	}
	if err != nil || len(rows) > maxNativeCatalogSelectors {
		return empty, nil, ErrNativeImport
	}
	digest := policyDigest(raw)
	catalog := NativeImportCatalog{SchemaVersion: NativeImportSourceCatalogSchema, Format: request.Format, SourceDigest: digest,
		Fingerprint: nativeSourceFingerprint(request, digest), Rows: []NativeImportCatalogRow{}}
	selectors := map[string]string{}
	facts := 0
	for i, row := range rows {
		for _, r := range row.rules {
			facts += 1 + len(r.Sources) + len(r.Destinations) + len(r.Protocols) + len(r.DestinationPorts)
		}
		if facts > maxNativeCatalogFacts {
			return empty, nil, ErrNativeImport
		}
		id := nativeSourceRowID(catalog.Fingerprint, row.selector, i+1)
		catalog.Rows = append(catalog.Rows, NativeImportCatalogRow{SelectionID: id, Position: i + 1, SummaryKind: row.kind,
			Rules: row.rules, Copyable: row.copyable})
		if row.copyable {
			selectors[id] = row.selector
		}
	}
	return catalog, selectors, nil
}

func sourcePrefix(s string) []netip.Prefix {
	if p, err := nativeImportPrefix(s); err == nil {
		return []netip.Prefix{p}
	}
	return nil
}

func nativeUCISourceRows(raw []byte) ([]nativeSourceRow, error) {
	sections, err := nativeUCISections(raw)
	if err != nil {
		return nil, err
	}
	registered := map[string]int{}
	routes := map[[2]string][]nativeUCISection{}
	for _, section := range sections {
		registered[section.name]++
		if section.kind == "route" || section.kind == "route6" {
			key := [2]string{section.kind, section.fields["table"]}
			routes[key] = append(routes[key], section)
		}
	}
	var rows []nativeSourceRow
	for _, section := range sections {
		if section.kind != "rule" && section.kind != "rule6" {
			continue
		}
		f := section.fields
		src, dst := sourcePrefix(f["src"]), sourcePrefix(f["dest"])
		priority, pErr := strconv.ParseUint(f["priority"], 10, 31)
		table, tErr := strconv.ParseUint(f["lookup"], 10, 32)
		routeKind := "route" + strings.TrimPrefix(section.kind, "rule")
		paths := routes[[2]string{routeKind, f["lookup"]}]
		isIPv6 := section.kind == "rule6"
		row := nativeSourceRow{selector: section.name, kind: "policy-route",
			copyable: section.name != "" && registered[section.name] == 1 && !section.unsupported && pErr == nil && priority > 0 &&
				tErr == nil && table != 0 && len(src) == 1 && src[0].Addr().Is6() == isIPv6 &&
				(f["dest"] == "" || len(dst) == 1 && dst[0].Addr().Is6() == isIPv6) && len(paths) > 0 &&
				(f["disabled"] == "" || f["disabled"] == "0") &&
				nativeOnlyFields(f, "src", "dest", "lookup", "priority", "in", "disabled")}
		seenDestinations := map[netip.Prefix]bool{}
		for _, route := range paths {
			r := route.fields
			target := sourcePrefix(r["target"])
			if len(target) != 1 || target[0].Addr().Is6() != isIPv6 || route.name == "" || r["interface"] == "" || route.unsupported ||
				!nativeOnlyFields(r, "interface", "target", "gateway", "table", "disabled") || r["disabled"] != "" && r["disabled"] != "0" {
				row.copyable = false
			}
			if len(target) == 1 && len(dst) == 1 {
				if target[0].Contains(dst[0].Addr()) && target[0].Bits() <= dst[0].Bits() {
					target = dst
				} else if !dst[0].Contains(target[0].Addr()) {
					continue
				}
			}
			if gateway := r["gateway"]; gateway != "" {
				if addr, err := netip.ParseAddr(gateway); err != nil || addr.Is6() != isIPv6 {
					row.copyable = false
				}
			}
			if len(target) == 1 {
				if seenDestinations[target[0]] {
					row.copyable = false
				}
				seenDestinations[target[0]] = true
			}
			row.rules = append(row.rules, NativeImportCatalogRule{Sources: src, Destinations: target, OutletFingerprint: NativeImportOutletFingerprint(r["interface"])})
		}
		if len(row.rules) == 0 {
			row.rules = []NativeImportCatalogRule{{Sources: src, Destinations: dst}}
			row.copyable = false
		}
		rows = append(rows, row)
		if len(rows) > maxNativeCatalogSelectors {
			return nil, ErrNativeImport
		}
	}
	return rows, nil
}

func nativePFSourceRows(raw []byte) ([]nativeSourceRow, error) {
	root, err := readNativeXML(raw)
	if err != nil || root.Name != "opnsense" {
		return nil, ErrNativeImport
	}
	rows := []nativeSourceRow{}
	if legacy, err := root.child("filter"); err == nil {
		i := 0
		for _, rule := range legacy.Children {
			if rule.Name != "rule" {
				continue
			}
			row := nativeSourceRow{selector: "filter/rule/" + strconv.Itoa(i), kind: "firewall-rule"}
			i++
			if pfOriginalOwned(rule, "descr") || pfOriginalOwned(rule, "description") {
				continue
			}
			summary := NativeImportCatalogRule{}
			_, copyErr := parsePFCopyRule(rule)
			row.copyable = copyErr == nil
			src, srcErr := rule.child("source")
			dest, destErr := rule.child("destination")
			if srcErr == nil && destErr == nil {
				source, _, _ := pfImportAddress(src)
				target, ports, _ := pfImportAddress(dest)
				if source.IsValid() {
					summary.Sources = []netip.Prefix{source}
				}
				if target.IsValid() {
					summary.Destinations = []netip.Prefix{target}
				}
				for _, port := range ports {
					summary.DestinationPorts = append(summary.DestinationPorts, domain.PortRange{First: port.First, Last: port.Last})
				}
			}
			summary.Protocols = nativeSourceProtocols(nativeXMLText(rule, "protocol"))
			summary.OutletFingerprint = NativeImportOutletFingerprint(nativeXMLText(rule, "gateway"))
			row.rules = []NativeImportCatalogRule{summary}
			rows = append(rows, row)
		}
	}
	if native, err := root.child("OPNsense"); err == nil {
		if firewall, err := native.child("Firewall"); err == nil {
			if filter, err := firewall.child("Filter"); err == nil {
				if modern, err := filter.child("rules"); err == nil {
					i := 0
					for _, rule := range modern.Children {
						if rule.Name != "rule" {
							continue
						}
						selector := "mvc/rule/" + strconv.Itoa(i)
						i++
						if pfOriginalOwned(rule, "description") {
							continue
						}
						rows = append(rows, nativeSourceRow{selector: selector, kind: "firewall-rule", rules: []NativeImportCatalogRule{{
							Sources: sourcePrefix(nativeXMLText(rule, "source_net")), Destinations: sourcePrefix(nativeXMLText(rule, "destination_net")),
							Protocols:         nativeSourceProtocols(strings.ToLower(nativeXMLText(rule, "protocol"))),
							OutletFingerprint: NativeImportOutletFingerprint(nativeXMLText(rule, "gateway")),
						}}})
					}
				}
			}
		}
	}
	return rows, nil
}

func nativeXMLText(n *nativeXML, field string) string {
	if child, err := n.child(field); err == nil && len(child.Children) == 0 {
		return strings.TrimSpace(child.Text)
	}
	return ""
}

func pfOriginalOwned(n *nativeXML, field string) bool {
	return strings.HasPrefix(nativeXMLText(n, field), "switchyard:")
}

func nativeSourceProtocols(s string) []uint16 {
	switch s {
	case "tcp":
		return []uint16{6}
	case "udp":
		return []uint16{17}
	case "icmp":
		return []uint16{1}
	case "icmpv6", "icmp6", "ipv6-icmp":
		return []uint16{58}
	case "sctp":
		return []uint16{132}
	default:
		if n, err := strconv.ParseUint(s, 10, 8); err == nil {
			return []uint16{uint16(n)}
		}
		return nil
	}
}

// NativeImportOutletFingerprint matches a source route against an authorized
// outlet without copying the source configuration's native name into the catalog.
func NativeImportOutletFingerprint(value string) string {
	if address, err := netip.ParseAddr(value); err == nil && address.Zone() == "" && !address.Is4In6() {
		value = address.String()
	} else if len(value) > 128 || !validPlanID(value) {
		return ""
	}
	return policyDigest([]byte("switchyard.native-import.outlet.v1\x00" + value))
}

func nativeBIRDSourceRows(raw []byte) ([]nativeSourceRow, error) {
	tokens, err := nativeBIRDTokens(raw)
	if err != nil {
		return nil, err
	}
	var rows []nativeSourceRow
	counts := map[string]int{}
	for i := 0; i+3 < len(tokens); i++ {
		if tokens[i].quoted || tokens[i].value != "protocol" || tokens[i+1].value != "static" || tokens[i+3].value != "{" {
			continue
		}
		name := tokens[i+2].value
		counts[name]++
		row := nativeSourceRow{selector: name, kind: "static-route", copyable: validPlanID(name)}
		depth := 1
		for j := i + 4; j < len(tokens) && depth > 0; {
			token := tokens[j]
			switch {
			case !token.quoted && token.value == "{":
				depth++
				row.copyable = false
			case !token.quoted && token.value == "}":
				depth--
			case depth == 1 && !token.quoted && token.value == "route" && j+4 < len(tokens):
				prefix := sourcePrefix(tokens[j+1].value)
				ok := len(prefix) == 1 && tokens[j+2].value == "via" && tokens[j+4].value == ";"
				if len(prefix) == 1 {
					row.rules = append(row.rules, NativeImportCatalogRule{Destinations: prefix, OutletFingerprint: NativeImportOutletFingerprint(tokens[j+3].value)})
				}
				row.copyable = row.copyable && ok
				if ok {
					j += 5
					continue
				}
			case depth == 1 && !token.quoted && slices.Contains([]string{"ipv4", "ipv6"}, token.value) && j+1 < len(tokens) && tokens[j+1].value == ";":
				j += 2
				continue
			default:
				row.copyable = false
			}
			j++
		}
		row.copyable = row.copyable && depth == 0 && len(row.rules) > 0
		rows = append(rows, row)
		if len(rows) > maxNativeCatalogSelectors {
			return nil, ErrNativeImport
		}
	}
	for i := range rows {
		rows[i].copyable = rows[i].copyable && counts[rows[i].selector] == 1
	}
	return rows, nil
}

func validTransferredSourceCatalog(task NativeImportTask, catalog *NativeImportCatalog) bool {
	if catalog == nil || catalog.SchemaVersion != NativeImportSourceCatalogSchema || catalog.Format != task.Catalog.Format || catalog.Rows == nil ||
		!validPathDigest(catalog.SourceDigest) || catalog.Fingerprint != nativeSourceFingerprint(task.Catalog, catalog.SourceDigest) ||
		len(catalog.Rows) > maxNativeCatalogSelectors || catalog.UnavailableCount != 0 {
		return false
	}
	kind := map[string]string{"uci-network.v1": "policy-route", "opnsense-filter.v1": "firewall-rule", "bird-static.v1": "static-route"}[catalog.Format]
	seen := map[string]bool{}
	facts := 0
	for i, row := range catalog.Rows {
		if !validPathDigest(row.SelectionID) || seen[row.SelectionID] || row.Position != i+1 || row.SummaryKind != kind || row.Copyable && len(row.Rules) == 0 {
			return false
		}
		seen[row.SelectionID] = true
		for _, rule := range row.Rules {
			facts += 1 + len(rule.Sources) + len(rule.Destinations) + len(rule.Protocols) + len(rule.DestinationPorts)
			if facts > maxNativeCatalogFacts || rule.EgressID != "" ||
				rule.OutletFingerprint != "" && !validPathDigest(rule.OutletFingerprint) ||
				!validSourcePrefixes(rule.Sources) || !validSourcePrefixes(rule.Destinations) {
				return false
			}
			if slices.ContainsFunc(rule.Protocols, func(p uint16) bool { return p > 255 }) ||
				slices.ContainsFunc(rule.DestinationPorts, func(port domain.PortRange) bool { return port.First > port.Last }) {
				return false
			}
		}
	}
	return true
}

func validSourcePrefixes(prefixes []netip.Prefix) bool {
	return !slices.ContainsFunc(prefixes, func(p netip.Prefix) bool {
		return !p.IsValid() || p != p.Masked() || !validAddress(p.Addr())
	})
}
