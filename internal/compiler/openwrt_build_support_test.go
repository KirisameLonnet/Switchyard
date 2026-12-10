package compiler

import (
	"strings"
	"testing"
)

func TestUnsupportedOpenWrtBuildReportsDetectedRelease(t *testing.T) {
	for _, row := range []struct {
		distribution string
		version      string
		target       string
		want         string
	}{
		{"OpenWrt", "25.12.7", "x86/64", "OpenWrt 25.12.7 x86/64"},
		{"ImmortalWrt", "24.10.5", "x86/64", "ImmortalWrt 24.10.5 x86/64"},
		{"", "25.12.6", "arm64", "OpenWrt 25.12.6 arm64"},
	} {
		if validOpenWrtBuild(row.distribution, row.version, row.target) {
			t.Fatalf("unsupported build %+v is accepted", row)
		}
		message := unsupportedOpenWrtBuild(row.distribution, row.version, row.target)
		for _, want := range []string{row.want, "not in the supported list", "docs/zh-CN/compatibility.md#固件升级与回退"} {
			if !strings.Contains(message, want) {
				t.Fatalf("message %q lacks %q", message, want)
			}
		}
	}
	for _, row := range []struct {
		distribution string
		version      string
		target       string
	}{
		{"OpenWrt", "25.12.6", "x86/64"},
		{"ImmortalWrt", "24.10.4", "x86/64"},
	} {
		if !validOpenWrtBuild(row.distribution, row.version, row.target) {
			t.Fatalf("listed build %+v is rejected", row)
		}
	}
}
