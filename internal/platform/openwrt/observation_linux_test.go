//go:build linux

package openwrt

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestNativeNetworkStatusRequiresExplicitState(t *testing.T) {
	const lan = `{"interface":"lan","device":"br-lan","proto":"static","up":false,"available":true,"pending":true,"dynamic":false}`
	const wan = `{"interface":"wan","device":"eth0","l3_device":"eth0","proto":"dhcp","up":true,"available":true,"pending":false,"dynamic":false}`
	raw := `{"interface":[` + wan + "," + lan + `]}`
	rows, err := parseInterfaces([]byte(raw))
	if err != nil || len(rows) != 2 || rows[0].Section != "lan" || rows[0].Up || !rows[0].Pending ||
		rows[1].L3Device != "eth0" || !rows[1].Up {
		t.Fatalf("native link state did not survive observation: rows=%+v err=%v", rows, err)
	}
	for _, malformed := range []string{
		strings.Replace(raw, `,"up":false`, "", 1),
		strings.Replace(raw, `"pending":true`, `"pending":null`, 1),
		strings.Replace(raw, `"interface":"wan"`, `"interface":"lan"`, 1),
	} {
		if rows, err := parseInterfaces([]byte(malformed)); len(rows) != 0 || !errors.Is(err, ErrObservation) {
			t.Fatalf("accepted unknown or ambiguous state: rows=%+v err=%v", rows, err)
		}
	}
}

func TestUnsupportedNativeReleaseReportsDetectedBuild(t *testing.T) {
	supported := boardRelease{Distribution: "OpenWrt", Version: "25.12.6", Revision: "r1", Target: "x86/64"}
	if !supportedNativeRelease(supported) {
		t.Fatal("the listed OpenWrt release is no longer accepted")
	}
	for _, release := range []boardRelease{
		{Distribution: "OpenWrt", Version: "25.12.7", Revision: "r1", Target: "x86/64"},
		{Distribution: "ImmortalWrt", Version: "24.10.5", Revision: "r1", Target: "x86/64"},
		{Distribution: "OpenWrt", Version: "25.12.6", Revision: "r1", Target: "arm64"},
	} {
		err := unsupportedNativeRelease(release)
		if !errors.Is(err, ErrPlatform) {
			t.Fatalf("unsupported release %+v did not keep ErrPlatform: %v", release, err)
		}
		for _, want := range []string{release.Distribution + " " + release.Version + " " + release.Target, "not in the supported list", "docs/zh-CN/compatibility.md#固件升级与回退"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("unsupported release %+v message %q lacks %q", release, err, want)
			}
		}
	}
}

func TestNormalizeFW4ActiveTableIgnoresOwnedDNSSetElementsOnly(t *testing.T) {
	renderTable := func(dnsSet, staticSet, operatorSet, unownedDNSSet string) []byte {
		var b strings.Builder
		b.WriteString("table inet fw4 {\n")
		b.WriteString(operatorSet)
		b.WriteString(dnsSet)
		b.WriteString(unownedDNSSet)
		b.WriteString(staticSet)
		b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n")
		return []byte(b.String())
	}

	operatorBase := "\tset lingti_underlay_private4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 10.0.0.0/8 }\n\t}\n\n"
	staticBase := "\tset sy_set_d381c492f5354799 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 1.0.0.0/8, 2.0.0.0/7 }\n\t}\n\n"
	unownedBase := "\tset sy_dns_custom {\n\t\ttype ipv4_addr\n\t\telements = { 198.51.100.1 }\n\t}\n\n"

	// 1. A table with no Switchyard-owned DNS sets is returned byte-for-byte unchanged.
	noOwnedDNS := renderTable("", staticBase, operatorBase, unownedBase)
	if got := normalizeFW4ActiveTable(noOwnedDNS); !bytes.Equal(got, noOwnedDNS) {
		t.Fatalf("table without owned DNS sets was modified:\ngot:\n%s\nwant:\n%s", got, noOwnedDNS)
	}

	// 2. Owned DNS sets differing in empty / single-line / multi-line elements normalize identically.
	dnsEmpty := "\tset sy_dns_1bdedd0921441989738f71c5 {\n\t\ttype ipv4_addr\n\t\tsize 16384\n\t\ttimeout 1h\n\t\tcomment \"switchyard:dns-set:1bdedd0921441989738f71c5033778cba2448c9118d7c522af9654363049a41f\"\n\t}\n\n"
	dnsSingleLine := "\tset sy_dns_1bdedd0921441989738f71c5 {\n\t\ttype ipv4_addr\n\t\tsize 16384\n\t\ttimeout 1h\n\t\tcomment \"switchyard:dns-set:1bdedd0921441989738f71c5033778cba2448c9118d7c522af9654363049a41f\"\n\t\telements = { 104.18.0.22 }\n\t}\n\n"
	dnsMultiLine := "\tset sy_dns_1bdedd0921441989738f71c5 {\n\t\ttype ipv4_addr\n\t\tsize 16384\n\t\ttimeout 1h\n\t\tcomment \"switchyard:dns-set:1bdedd0921441989738f71c5033778cba2448c9118d7c522af9654363049a41f\"\n\t\telements = { 34.3.0.27, 34.3.1.27,\n\t\t\t     104.18.0.22, 142.250.117.207 }\n\t}\n\n"

	baseRaw := renderTable(dnsEmpty, staticBase, operatorBase, unownedBase)
	baseNorm := normalizeFW4ActiveTable(baseRaw)
	baseDigest := observationDigest(baseNorm)
	for name, dns := range map[string]string{"single-line": dnsSingleLine, "multi-line": dnsMultiLine} {
		gotNorm := normalizeFW4ActiveTable(renderTable(dns, staticBase, operatorBase, unownedBase))
		if !bytes.Equal(gotNorm, baseNorm) || observationDigest(gotNorm) != baseDigest {
			t.Fatalf("owned DNS set %s elements changed normalized table:\ngot:\n%s\nwant:\n%s", name, gotNorm, baseNorm)
		}
	}

	// 3. Changing owned DNS set timeout, size, or comment still changes the digest.
	for name, mutated := range map[string]string{
		"timeout": strings.Replace(dnsSingleLine, "timeout 1h", "timeout 30m", 1),
		"size":    strings.Replace(dnsSingleLine, "size 16384", "size 8192", 1),
		"comment": strings.Replace(dnsSingleLine, "1bdedd0921441989738f71c5033778cba2448c9118d7c522af9654363049a41f", strings.Repeat("a", 64), 1),
	} {
		gotDigest := observationDigest(normalizeFW4ActiveTable(renderTable(mutated, staticBase, operatorBase, unownedBase)))
		if gotDigest == baseDigest {
			t.Fatalf("mutating owned DNS set %s did not change normalized digest", name)
		}
	}

	// 4. Changing elements of static sy_set_*, operator sets, or unowned sy_dns_* sets still changes the digest.
	for name, table := range map[string][]byte{
		"static sy_set":  renderTable(dnsSingleLine, strings.Replace(staticBase, "2.0.0.0/7", "4.0.0.0/6", 1), operatorBase, unownedBase),
		"operator set":   renderTable(dnsSingleLine, staticBase, strings.Replace(operatorBase, "10.0.0.0/8", "172.16.0.0/12", 1), unownedBase),
		"unowned sy_dns": renderTable(dnsSingleLine, staticBase, operatorBase, strings.Replace(unownedBase, "198.51.100.1", "203.0.113.1", 1)),
	} {
		if gotDigest := observationDigest(normalizeFW4ActiveTable(table)); gotDigest == baseDigest {
			t.Fatalf("mutating %s elements did not change normalized digest", name)
		}
	}
}
