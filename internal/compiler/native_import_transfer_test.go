package compiler

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestNativeImportTransferKeepsSourceAndDraftOnTheirOwningHosts(t *testing.T) {
	const secret = "unrelated-native-private-value"
	for _, row := range []struct{ format, raw string }{
		{"bird-static.v1", `protocol static route_this { ipv4; route 0.0.0.0/0 via "tun0"; } protocol bgp untouched { password "` + secret + `"; }`},
		{"opnsense-filter.v1", `<opnsense><system><password>` + secret + `</password></system><filter><rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><statetype>keep state</statetype><protocol>tcp</protocol><source><address>10.64.20.15</address></source><destination><address>203.0.113.20/32</address></destination><gateway>EXISTING</gateway></rule></filter></opnsense>`},
		{"uci-network.v1", "config rule 'selected'\n option src '10.64.20.0/24'\n option priority '96'\n option lookup '204'\nconfig route 'default'\n option interface 'tun0'\n option target '0.0.0.0/0'\n option table '204'\nconfig interface 'private'\n option private_key '" + secret + "'\n"},
	} {
		t.Run(row.format, func(t *testing.T) {
			mapping := nativeImportFixture(row.format)
			job := NativeImportTask{ID: strings.Repeat("a", 64), Catalog: NativeImportCatalogRequest{
				Format: row.format, TenantID: mapping.TenantID, NodeID: mapping.NodeID, NamespaceID: mapping.NamespaceID,
				Subjects: mapping.Subjects, Egresses: mapping.Egresses,
			}}
			inspected := ExecuteNativeImportTask(job, []byte(row.raw))
			if !ValidateNativeImportResult(job, inspected) || inspected.Catalog == nil || len(inspected.Catalog.Rows) != 1 {
				t.Fatalf("invalid node catalog: %+v", inspected)
			}
			job.Fingerprint, job.Selections = inspected.Catalog.Fingerprint, []string{inspected.Catalog.Rows[0].SelectionID}
			result := ExecuteNativeImportTask(job, []byte(row.raw))
			if !ValidateNativeImportResult(job, result) || result.Transfer == nil {
				t.Fatalf("invalid native transfer: %+v", result)
			}
			transport, _ := json.Marshal(result)
			if strings.Contains(string(transport), secret) || strings.Contains(string(transport), "independent") {
				t.Fatal("unrelated native or policy data escaped the scoped transfer")
			}
			stale := ExecuteNativeImportTask(job, []byte(row.raw+"\n"))
			if stale.State != "stale" || !ValidateNativeImportResult(job, stale) {
				t.Fatalf("changed node file reused the old selection: %+v", stale)
			}
			merged, err := MergeNativePolicyImportTransfer(job, result.Transfer, []string{"independent"}, nativeImportBase)
			if err != nil || merged.Installable || strings.Contains(string(merged.Candidate), "independent") || strings.Contains(string(merged.Candidate), secret) {
				t.Fatalf("scoped transfer failed to create a copy-only draft: %v", err)
			}
			result.Transfer.Rules[0].Match.Sources[0] = netip.MustParsePrefix("10.64.20.99/32")
			if ValidateNativeImportResult(job, result) {
				t.Fatal("node added a source outside the authorized mapping")
			}
		})
	}
}
