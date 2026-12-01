package compiler

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

type nativeXML struct {
	Name     string
	Text     string
	Children []*nativeXML
}

func readNativeXML(raw []byte) (*nativeXML, error) {
	d := xml.NewDecoder(bytes.NewReader(raw))
	var root *nativeXML
	stack := []*nativeXML{}
	work := 0
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrNativeImport
		}
		work++
		if work > 200000 {
			return nil, ErrNativeImport
		}
		switch t := token.(type) {
		case xml.StartElement:
			if t.Name.Space != "" || len(stack) >= 64 {
				return nil, ErrNativeImport
			}
			n := &nativeXML{Name: t.Name.Local}
			if len(stack) == 0 {
				if root != nil {
					return nil, ErrNativeImport
				}
				root = n
			} else {
				p := stack[len(stack)-1]
				p.Children = append(p.Children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, ErrNativeImport
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			} else if strings.TrimSpace(string(t)) != "" {
				return nil, ErrNativeImport
			}
		case xml.Directive:
			return nil, ErrNativeImport
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, ErrNativeImport
	}
	return root, nil
}
func (n *nativeXML) child(name string) (*nativeXML, error) {
	var out *nativeXML
	if n == nil {
		return nil, ErrNativeImport
	}
	for _, c := range n.Children {
		if c.Name == name {
			if out != nil {
				return nil, ErrNativeImport
			}
			out = c
		}
	}
	if out == nil {
		return nil, ErrNativeImport
	}
	return out, nil
}
func (n *nativeXML) fields() (map[string]string, error) {
	out := map[string]string{}
	for _, c := range n.Children {
		if _, ok := out[c.Name]; ok || len(c.Children) != 0 {
			return nil, ErrNativeImport
		}
		out[c.Name] = strings.TrimSpace(c.Text)
	}
	return out, nil
}
func pfImportAddress(n *nativeXML) (netip.Prefix, []intentPort, error) {
	f, err := n.fields()
	if err != nil || !nativeOnlyFields(f, "any", "address", "port") {
		return netip.Prefix{}, nil, ErrNativeImport
	}
	var p netip.Prefix
	if _, any := f["any"]; any {
		if len(f) > 1 {
			return p, nil, ErrNativeImport
		}
	} else {
		p, err = nativeImportPrefix(f["address"])
		if err != nil {
			return p, nil, err
		}
	}
	var ports []intentPort
	if f["port"] != "" {
		values := strings.Split(f["port"], "-")
		if len(values) > 2 {
			return p, nil, ErrNativeImport
		}
		first, e := strconv.ParseUint(values[0], 10, 16)
		if e != nil || first == 0 {
			return p, nil, ErrNativeImport
		}
		last := first
		if len(values) == 2 {
			last, e = strconv.ParseUint(values[1], 10, 16)
			if e != nil || last < first {
				return p, nil, ErrNativeImport
			}
		}
		ports = []intentPort{{First: uint16(first), Last: uint16(last)}}
	}
	return p, ports, nil
}
func importPFPolicy(req NativeImportRequest, raw []byte) ([]NativeImportedRule, error) {
	root, err := readNativeXML(raw)
	if err != nil || root.Name != "opnsense" {
		return nil, ErrNativeImport
	}
	filter, err := root.child("filter")
	if err != nil {
		return nil, err
	}
	native := []*nativeXML{}
	for _, c := range filter.Children {
		if c.Name == "rule" {
			native = append(native, c)
		}
	}
	selected := map[int]bool{}
	for _, id := range req.Selections {
		suffix, ok := strings.CutPrefix(id, "filter/rule/")
		i, e := strconv.Atoi(suffix)
		if !ok || e != nil || i < 0 || i >= len(native) || strconv.Itoa(i) != suffix || selected[i] {
			return nil, ErrNativeImport
		}
		selected[i] = true
	}
	var out []NativeImportedRule
	for i, row := range native {
		if !selected[i] {
			continue
		}
		fields := map[string]string{}
		var source, dest *nativeXML
		for _, c := range row.Children {
			if c.Name == "source" {
				if source != nil {
					return nil, ErrNativeImport
				}
				source = c
				continue
			}
			if c.Name == "destination" {
				if dest != nil {
					return nil, ErrNativeImport
				}
				dest = c
				continue
			}
			if len(c.Children) != 0 {
				return nil, ErrNativeImport
			}
			if _, ok := fields[c.Name]; ok {
				return nil, ErrNativeImport
			}
			fields[c.Name] = strings.TrimSpace(c.Text)
		}
		if source == nil || dest == nil || !nativeOnlyFields(fields, "type", "interface", "ipprotocol", "protocol", "gateway", "statetype", "descr", "tracker", "disabled", "quick", "direction", "floating", "uuid") || fields["disabled"] != "" && fields["disabled"] != "0" || fields["floating"] != "" || fields["direction"] != "" && fields["direction"] != "in" || fields["quick"] != "" && fields["quick"] != "1" || fields["statetype"] != "keep state" || fields["type"] != "pass" {
			return nil, ErrNativeImport
		}
		src, srcPorts, err := pfImportAddress(source)
		if err != nil || len(srcPorts) != 0 {
			return nil, ErrNativeImport
		}
		sources, err := importSubjects(req, src, fields["interface"])
		if err != nil {
			return nil, err
		}
		dst, ports, err := pfImportAddress(dest)
		if err != nil {
			return nil, err
		}
		family := fields["ipprotocol"]
		if family != "inet" && family != "inet6" {
			return nil, ErrNativeImport
		}
		for _, s := range sources {
			if (family == "inet6") != s.Addr().Is6() {
				return nil, ErrNativeImport
			}
		}
		if dst.IsValid() && (family == "inet6") != dst.Addr().Is6() {
			return nil, ErrNativeImport
		}
		var protocols []uint16
		switch fields["protocol"] {
		case "", "any":
		case "tcp":
			protocols = []uint16{6}
		case "udp":
			protocols = []uint16{17}
		case "icmp":
			protocols = []uint16{1}
		case "ipv6-icmp":
			protocols = []uint16{58}
		default:
			n, e := strconv.ParseUint(fields["protocol"], 10, 8)
			if e != nil {
				return nil, ErrNativeImport
			}
			protocols = []uint16{uint16(n)}
		}
		if len(ports) > 0 && (len(protocols) != 1 || protocols[0] != 6 && protocols[0] != 17) {
			return nil, ErrNativeImport
		}
		if fields["gateway"] == "" {
			return nil, ErrNativeImport
		}
		egress, err := importEgress(req, "", "", fields["gateway"], netip.Addr{})
		if err != nil {
			return nil, err
		}
		rule := NativeImportedRule{selector: "filter/rule/" + strconv.Itoa(i), priority: int64(i), Match: nativeImportedMatch{Sources: sources, Protocols: protocols, Ports: ports}, Action: nativeImportedAction{Kind: "route", Egress: egress}}
		if dst.IsValid() {
			rule.Match.Destinations = []netip.Prefix{dst}
		}
		out = append(out, rule)
	}
	return out, nil
}
