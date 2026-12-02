package compiler

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNativeImportSourceOnlyListsAndThenCopiesSameNativeRules(t *testing.T) {
	const private = "private-config-value"
	sources := []struct{ format, outlet, raw string }{
		{"uci-network.v1", "tun0", "config rule\n option src '10.64.20.0/24'\n option priority '96'\n option lookup '204'\nconfig route\n option interface 'tun0'\n option target '0.0.0.0/0'\n option table '204'\nconfig route6\n option interface 'tun6'\n option target '::/0'\n option table '204'\nconfig interface 'secrets'\n option private_key '" + private + "'\n"},
		{"opnsense-filter.v1", "EXISTING", `<opnsense><system><password>` + private + `</password></system><filter><rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><statetype>keep state</statetype><protocol>tcp</protocol><source><address>10.64.20.15</address></source><destination><address>203.0.113.20/32</address></destination><gateway>EXISTING</gateway></rule></filter></opnsense>`},
		{"bird-static.v1", "tun0", `protocol static operator_only_name { ipv4; route 0.0.0.0/0 via "tun0"; } protocol bgp named { password "` + private + `"; }`},
	}
	for _, fixture := range sources {
		t.Run(fixture.format, func(t *testing.T) {
			mappings := nativeImportFixture(fixture.format)
			task := NativeImportTask{ID: strings.Repeat("a", 64), SourceOnly: true, Catalog: NativeImportCatalogRequest{
				TenantID: mappings.TenantID, NodeID: mappings.NodeID, NamespaceID: mappings.NamespaceID, Format: mappings.Format,
			}}
			inspection := ExecuteNativeImportTask(task, []byte(fixture.raw))
			if !ValidateNativeImportResult(task, inspection) || inspection.Catalog == nil || len(inspection.Catalog.Rows) != 1 {
				t.Fatalf("source-only import must see configured rules without mappings: %+v", inspection)
			}
			row := inspection.Catalog.Rows[0]
			if !row.Copyable || row.SummaryKind == "" || len(row.Rules) != 1 || len(row.Rules[0].Destinations) != 1 {
				t.Fatalf("unexpected inventory: %+v", row)
			}
			if fingerprint := row.Rules[0].OutletFingerprint; !validPathDigest(fingerprint) || fingerprint != NativeImportOutletFingerprint(fixture.outlet) {
				t.Fatal("source-only import cannot match the authorized outlet")
			}
			canonical, _ := json.Marshal(inspection)
			for _, secret := range []string{private, "operator_only_name", "tun0", "EXISTING", "@rule"} {
				if strings.Contains(string(canonical), secret) {
					t.Fatalf("source-only result exposed native text %q", secret)
				}
			}
			task.Catalog.Subjects, task.Catalog.Egresses = mappings.Subjects, mappings.Egresses
			task.Fingerprint, task.Selections = inspection.Catalog.Fingerprint, []string{row.SelectionID}
			proposal := ExecuteNativeImportTask(task, []byte(fixture.raw))
			if !ValidateNativeImportResult(task, proposal) || proposal.Transfer == nil || proposal.Transfer.Rules[0].Action.Egress != "proxy" {
				t.Fatalf("inspected rule did not map to the selected native egress: %+v", proposal)
			}
			if _, err := MergeNativePolicyImportTransfer(task, proposal.Transfer, nil, nativeImportBase); err != nil {
				t.Fatal(err)
			}
			stale := ExecuteNativeImportTask(task, []byte(fixture.raw+"\n"))
			if stale.State != "stale" || !ValidateNativeImportResult(task, stale) {
				t.Fatal("original native bytes were changed after source-only inspection")
			}
			task.Catalog.Egresses = mappings.Egresses[:1]
			missing := ExecuteNativeImportTask(task, []byte(fixture.raw))
			if missing.State != "mapping-unavailable" || !ValidateNativeImportResult(task, missing) {
				t.Fatal("missing eligible egress did not produce the explicit mapping state")
			}
		})
	}
}

func TestNativeImportSourceShowsExistingPFModelsWithoutLeakingOwnedOrRawFields(t *testing.T) {
	raw := []byte(`<opnsense><filter><rule><type>pass</type><disabled>1</disabled><interface>lan</interface><ipprotocol>inet</ipprotocol>
<statetype>keep state</statetype><source><address>192.0.2.14</address></source><destination><any/></destination><gateway>EXISTING</gateway></rule></filter>
<OPNsense><Firewall><Filter><rules>
<rule><description>switchyard:managed:policy</description><source_net>192.0.2.9</source_net></rule>
<rule><description>private native label</description><source_net>192.0.2.4</source_net><destination_net>203.0.113.8</destination_net><protocol>UDP</protocol></rule>
</rules></Filter></Firewall></OPNsense></opnsense>`)
	task := NativeImportTask{ID: strings.Repeat("b", 64), SourceOnly: true, Catalog: NativeImportCatalogRequest{
		TenantID: "tenant", NodeID: "router", NamespaceID: "root", Format: "opnsense-filter.v1"}}
	result := ExecuteNativeImportTask(task, raw)
	if !ValidateNativeImportResult(task, result) || result.Catalog == nil || len(result.Catalog.Rows) != 2 || result.Catalog.Rows[0].Copyable || result.Catalog.Rows[1].Copyable {
		t.Fatalf("modern PF listing: %+v", result)
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "192.0.2.9") || strings.Contains(string(encoded), "private native label") ||
		!strings.Contains(string(encoded), "192.0.2.4/32") || !strings.Contains(string(encoded), "192.0.2.14/32") {
		t.Fatal("catalog unexpectedly includes raw or Switchyard-owned fields")
	}
}
