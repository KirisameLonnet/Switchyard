package compiler

import (
	"bytes"
	"fmt"

	"switchyard/internal/domain"
)

// RenderOpenWrtFW4Routed produces a single definitions include for both
// chains. Approved flows return to ordinary fw4 policy; they never accept
// packets ahead of the native firewall's own decisions.
func RenderOpenWrtFW4Routed(p domain.OpenWrtRoutedProgram) []byte {
	if !p.Valid() {
		return nil
	}
	var out bytes.Buffer
	chain := "swy_" + p.Lease.LeaseID
	assignment := fmt.Sprintf("(meta mark & %#x) | %#x", ^p.Mask, p.Mark)
	match := fmt.Sprintf("meta mark & %#x == %#x", p.Mask, p.Mark)
	if ^p.Mask == 0 {
		assignment = fmt.Sprintf("%#x", p.Mark)
		match = fmt.Sprintf("meta mark == %#x", p.Mark)
	}
	fmt.Fprintf(&out, "chain %s_cls {\n", chain)
	for i, pair := range p.Pairs {
		family := "ip"
		if pair.Source.Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&out, "\tiifname %q %s saddr %s %s daddr %s meta mark set %s counter return comment \"switchyard:%s:class:%d\"\n",
			p.Ingress, family, pair.Source, family, pair.Destination, assignment, p.Lease.LeaseID, i)
	}
	out.WriteString("}\n")
	fmt.Fprintf(&out, "chain %s {\n", chain)
	for i, pair := range p.Pairs {
		family := "ip"
		if pair.Source.Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&out, "\tiifname %q %s saddr %s %s daddr %s oifname %q %s rt %s nexthop %s counter return comment \"switchyard:%s:route:%d\"\n",
			p.Ingress, family, pair.Source, family, pair.Destination, p.Egress, match, family, pair.Gateway, p.Lease.LeaseID, i)
	}
	for i, prefix := range p.Sources {
		family := "ip"
		if prefix.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&out, "\tiifname %q %s saddr %s counter drop comment \"switchyard:%s:unmatched:%d\"\n", p.Ingress, family, prefix, p.Lease.LeaseID, i)
		if out.Len()+2 > MaxOpenWrtFW4Fragment {
			return nil
		}
	}
	out.WriteString("}\n")
	return out.Bytes()
}
