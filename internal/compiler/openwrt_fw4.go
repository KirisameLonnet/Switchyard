package compiler

import (
	"bytes"
	"fmt"

	"switchyard/internal/domain"
)

// MaxOpenWrtFW4Fragment bounds one leased fw4 definitions file. A routed
// program may declare interval sets holding the full node prefix budget, so
// the file limit covers the worst-case textual member list with room for the
// fixed rule window.
const MaxOpenWrtFW4Fragment = 4 << 20

// RenderOpenWrtFW4Block returns the exact declaration the node may install.
func RenderOpenWrtFW4Block(plan domain.OpenWrtForwardBlockPlan) []byte {
	if !plan.Valid() {
		return nil
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "chain swy_%s {\n", plan.Lease.LeaseID)
	for i, prefix := range plan.SourcePrefixes {
		family := "ip"
		if prefix.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&out, "\tiifname %q %s saddr %s counter drop comment \"switchyard:%s:block:%d\"\n",
			plan.Expected.L3Device, family, prefix, plan.Lease.LeaseID, i)
		if out.Len()+2 > MaxOpenWrtFW4Fragment {
			return nil
		}
	}
	out.WriteString("}\n")
	if plan.NeutralClassifier {
		fmt.Fprintf(&out, "chain swy_%s_cls { }\n", plan.Lease.LeaseID)
	}
	if out.Len() > MaxOpenWrtFW4Fragment {
		return nil
	}
	return out.Bytes()
}
