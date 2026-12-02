package compiler

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestNativeImportCatalogDoesNotDiscloseNativeText(t *testing.T) {
	const private = "private-value-never-render"
	const selectionName = "operator-created-secret-name"
	cases := []struct {
		format, contents string
	}{
		{"uci-network.v1", "config rule '" + selectionName + "'\n option src '10.64.20.0/24'\n option priority '96'\n option lookup '204'\nconfig route 'default'\n option interface 'tun0'\n option target '0.0.0.0/0'\n option table '204'\nconfig interface 'private'\n option private_key '" + private + "'\n"},
		{"opnsense-filter.v1", `<opnsense><wireguard><privateKey>` + private + `</privateKey></wireguard><filter><rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><statetype>keep state</statetype><source><address>10.64.20.15</address></source><destination><address>203.0.113.20/32</address></destination><gateway>EXISTING</gateway><descr>` + selectionName + `</descr></rule></filter></opnsense>`},
		{"bird-static.v1", `protocol static ` + selectionName + ` { ipv4; route 0.0.0.0/0 via "tun0"; } protocol bgp unrelated { password "` + private + `"; }`},
	}
	for _, test := range cases {
		t.Run(test.format, func(t *testing.T) {
			raw := []byte(test.contents)
			fixture := nativeImportFixture(test.format)
			request := NativeImportCatalogRequest{TenantID: fixture.TenantID, NodeID: fixture.NodeID, NamespaceID: fixture.NamespaceID,
				Format: fixture.Format, Subjects: fixture.Subjects, Egresses: fixture.Egresses}
			catalog, err := InspectNativePolicyImport(request, raw)
			if err != nil || len(catalog.Rows) != 1 || catalog.Rows[0].Rules[0].EgressID != "proxy" {
				t.Fatalf("unexpected native catalog: %+v %v", catalog, err)
			}
			msg, err := json.Marshal(catalog)
			if err != nil || strings.Contains(string(msg), private) || strings.Contains(string(msg), selectionName) || strings.Contains(string(msg), "tun0") {
				t.Fatalf("catalog contains private native text: %s %v", msg, err)
			}
			slices.Reverse(request.Egresses)
			selection := NativeImportCatalogSelection{Catalog: request, Fingerprint: catalog.Fingerprint, Selections: []string{catalog.Rows[0].SelectionID}}
			proposal, err := PrepareCatalogNativePolicyImport(selection, raw, nativeImportBase)
			if err != nil || proposal.Installable || proposal.Provenance.Selections[0] != catalog.Rows[0].SelectionID ||
				strings.Contains(string(proposal.Candidate), private) || strings.Contains(string(proposal.Candidate), selectionName) {
				t.Fatalf("invalid private copy draft: %s %v", proposal.Candidate, err)
			}
			if !slices.Equal(raw, []byte(test.contents)) {
				t.Fatal("inspection or drafting modified source bytes")
			}
			if _, err := AnalyzeIntentSnapshot(request.TenantID, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "browser-copy", Digest: proposal.CandidateHash, Content: proposal.Candidate}); err != nil {
				t.Fatalf("copy is not a valid ordinary intent draft: %v", err)
			}
			if _, err := PrepareCatalogNativePolicyImport(selection, append(slices.Clone(raw), ' '), nativeImportBase); !errors.Is(err, ErrNativeImport) {
				t.Fatalf("stale selection still usable: %v", err)
			}
			selection.Catalog.NodeID = "another-node"
			if _, err := PrepareCatalogNativePolicyImport(selection, raw, nativeImportBase); !errors.Is(err, ErrNativeImport) {
				t.Fatalf("another node's selection still usable: %v", err)
			}
		})
	}
}

func TestNativeImportCatalogOnlyQueuesIndividuallySupportedSelections(t *testing.T) {
	raw := []byte(`protocol static first { ipv4; route 0.0.0.0/0 via "tun0"; }
protocol static changes-meaning { ipv4; route 203.0.113.0/24 via "tun2"; preference 300; }
protocol static overlaps-first { ipv4; route 0.0.0.0/0 via "tun2"; }`)
	fixture := nativeImportFixture("bird-static.v1")
	request := NativeImportCatalogRequest{TenantID: fixture.TenantID, NodeID: fixture.NodeID, NamespaceID: fixture.NamespaceID,
		Format: fixture.Format, Subjects: fixture.Subjects, Egresses: fixture.Egresses}
	catalog, err := InspectNativePolicyImport(request, raw)
	if err != nil || len(catalog.Rows) != 2 || catalog.UnavailableCount != 1 || catalog.Rows[1].Position != 3 {
		t.Fatalf("unsupported native protocol was made selectable: %+v %v", catalog, err)
	}
	selection := NativeImportCatalogSelection{Catalog: request, Fingerprint: catalog.Fingerprint,
		Selections: []string{catalog.Rows[0].SelectionID, catalog.Rows[1].SelectionID}}
	if _, err := PrepareCatalogNativePolicyImport(selection, raw, nativeImportBase); !errors.Is(err, ErrNativeImport) {
		t.Fatalf("individually selectable protocols are ambiguous together: %v", err)
	}
	selection.Selections = []string{"changes-meaning"}
	if _, err := PrepareCatalogNativePolicyImport(selection, raw, nativeImportBase); !errors.Is(err, ErrNativeImport) {
		t.Fatalf("raw native selector bypassed accepted catalog: %v", err)
	}
}
