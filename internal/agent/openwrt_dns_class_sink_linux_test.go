//go:build linux

package agent

import (
	"testing"

	"switchyard/internal/domain"
)

func TestDNSClassSinkReadback(t *testing.T) {
	sink := domain.DNSClassSink{Device: "swysink", Table: 200, Priority: 90}
	binding := domain.DNSClassUpstreamBinding{Mark: 0x40, Mask: 0xff}
	rules := `[{"priority":0,"src":"all","table":"local"},{"priority":90,"src":"all","fwmark":"0x40","fwmask":"0xff","table":"200"},{"priority":32766,"src":"all","table":"main"}]`
	routes := `[{"dst":"default","dev":"swysink","flags":[]}]`
	if !dnsClassSinkInstalled([]byte(rules), []byte(routes), sink, binding) {
		t.Fatal("installed sink not recognised")
	}
	for name, change := range map[string][3]string{
		"rule missing":   {`[{"priority":0,"table":"local"}]`, routes, ""},
		"wrong priority": {`[{"priority":91,"fwmark":"0x40","fwmask":"0xff","table":"200"}]`, routes, ""},
		"wrong table":    {`[{"priority":90,"fwmark":"0x40","fwmask":"0xff","table":"201"}]`, routes, ""},
		"wrong mask":     {`[{"priority":90,"fwmark":"0x40","fwmask":"0xf0","table":"200"}]`, routes, ""},
		"unmarked rule":  {`[{"priority":90,"table":"200"}]`, routes, ""},
		"empty table":    {rules, `[]`, ""},
		"real egress":    {rules, `[{"dst":"default","dev":"eth1"}]`, ""},
		"via gateway":    {rules, `[{"dst":"default","dev":"swysink","gateway":"10.0.0.1"}]`, ""},
		"extra route":    {rules, `[{"dst":"default","dev":"swysink"},{"dst":"10.0.0.0/8","dev":"eth1"}]`, ""},
		"garbage":        {`x`, routes, ""},
	} {
		if dnsClassSinkInstalled([]byte(change[0]), []byte(change[1]), sink, binding) {
			t.Fatalf("%s accepted", name)
		}
	}
}
