package opnsense

import (
	"errors"
	"strings"
	"testing"
)

func TestInventoryProjectionKeepsNativeKeysAndDropsSecrets(t *testing.T) {
	const raw = `<?xml version="1.0"?><opnsense><system><password>not-a-real-secret</password></system><interfaces><wan><if>vtnet0</if><descr><![CDATA[Native WAN]]></descr><pppPassword>not-a-real-secret</pppPassword></wan><lan><if>epair0a</if><descr>Native &amp; routed</descr></lan></interfaces><vpn><privatekey>not-a-real-secret</privatekey></vpn></opnsense>`
	rows, digest, err := ParseInventoryConfig([]byte(raw))
	if err != nil || len(digest) != 64 || len(rows) != 2 || rows[0].ConfigurationID != "interfaces/lan" || rows[0].Device != "epair0a" ||
		rows[0].Description != "Native & routed" || rows[1].Description != "Native WAN" {
		t.Fatalf("native identity projection: %+v %v", rows, err)
	}
	for _, bad := range []string{
		strings.Replace(raw, "</interfaces>", "<lan><if>epair0a</if></lan></interfaces>", 1),
		strings.Replace(raw, "<if>vtnet0</if>", "<if>vtnet0</if><if>epair0a</if>", 1),
		strings.Replace(raw, "<if>vtnet0</if>", "<if>--help</if>", 1),
		strings.Replace(raw, "</opnsense>", "<interfaces/></opnsense>", 1),
		strings.Replace(raw, "</opnsense>", "</opnsense><another/>", 1),
		strings.ReplaceAll(raw, "opnsense", "foreign-root"),
	} {
		if _, _, err := ParseInventoryConfig([]byte(bad)); !errors.Is(err, ErrInventory) || strings.Contains(err.Error(), "not-a-real-secret") {
			t.Fatalf("ambiguous native model or sensitive error admitted: %v", err)
		}
	}
}

func TestInventoryMediaDoesNotInferCarrierFromAdministrativeFlags(t *testing.T) {
	for raw, want := range map[string]string{"vtnet0: flags=8843<UP,BROADCAST,RUNNING>\n": "unknown", "\tstatus: active\n": "up", "\tstatus: no carrier\n": "down", "\tstatus: novel-state\n": "unknown"} {
		got, err := ParseInventoryLink(raw)
		if err != nil || got != want {
			t.Fatalf("media %q = %q %v", raw, got, err)
		}
	}
	if _, err := ParseInventoryLink("status: active\nstatus: no carrier\n"); !errors.Is(err, ErrInventory) {
		t.Fatal("contradictory media states were silently overwritten")
	}
}

func TestUnsupportedOPNsensePlatformReportsDetectedRelease(t *testing.T) {
	for _, row := range []struct {
		version string
		kernel  string
		want    string
	}{
		{"OPNsense 25.7.1 (amd64)", "", "OPNsense 25.7.1 (amd64)"},
		{"OPNsense 26.1.11_10 (amd64)", "13.2-RELEASE", "OPNsense 26.1.11_10 (amd64) / 13.2-RELEASE"},
	} {
		err := unsupportedOPNsensePlatform(row.version, row.kernel)
		if !errors.Is(err, ErrInventoryPlatform) {
			t.Fatalf("unsupported release %q did not keep ErrInventoryPlatform: %v", row.version, err)
		}
		for _, want := range []string{row.want, "not in the supported list", "docs/zh-CN/compatibility.md#固件升级与回退"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("unsupported release %q message %q lacks %q", row.version, err, want)
			}
		}
	}
}
