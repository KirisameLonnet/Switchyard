//go:build linux

package openwrt

import (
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
