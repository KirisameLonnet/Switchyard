package egressshadow

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

var shadowNow = time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)

func shadowFlow(device, deviceName, class string, kind domain.ShadowClassKind) domain.ShadowFlow {
	return domain.ShadowFlow{TenantID: "tenant", NodeID: "dorm", NamespaceID: "root", DeviceID: device,
		DeviceName: deviceName, Class: domain.ShadowClass{Kind: kind, NativeName: class},
		Source: netip.MustParseAddr("192.0.2.10"), Destination: netip.MustParseAddr("203.0.113.80")}
}

func shadowInput(flows ...domain.ShadowFlow) Input {
	return Input{Mode: domain.ShadowModeShadow, TenantID: "tenant", NodeID: "dorm", NamespaceID: "root",
		AuthorityID: "authority", Epoch: "epoch-1", Generation: 7, Now: shadowNow, Flows: flows,
		Candidates: map[string]domain.ShadowCandidateEgress{}, Actual: map[string]domain.ShadowActualEgress{},
		ActualErrors: map[string]string{}}
}

func TestCompareReportsPerDeviceAndClass(t *testing.T) {
	laptop := shadowFlow("laptop", "笔记本", "境外解析上游", domain.ShadowClassListGroup)
	nas := shadowFlow("nas", "客厅 NAS", "默认", domain.ShadowClassDefault)
	in := shadowInput(laptop, nas)
	in.Candidates[Key(laptop)] = domain.ShadowCandidateEgress{EgressID: "tun1", NativeName: "宿舍 TUN1", Table: 102, Mark: 0x12}
	in.Actual[Key(laptop)] = domain.ShadowActualEgress{EgressID: "tun1", NativeName: "宿舍 TUN1", Table: 102, Mark: 0x12, Probe: "route-get"}
	in.Candidates[Key(nas)] = domain.ShadowCandidateEgress{EgressID: "tun2", NativeName: "宿舍 TUN2", Table: 103, Mark: 0x13}
	in.Actual[Key(nas)] = domain.ShadowActualEgress{EgressID: "tun1", NativeName: "宿舍 TUN1", Table: 102, Mark: 0x12, Probe: "nft-rule"}
	report, err := Compare(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Flows) != 2 || len(report.Divergences) != 1 {
		t.Fatalf("expected two classes and one divergence: %+v", report)
	}
	divergence := report.Divergences[0]
	if divergence.Flow.DeviceName != "客厅 NAS" || divergence.Kind != domain.ShadowDivergenceMove ||
		divergence.Actual == nil || divergence.Candidate == nil ||
		divergence.Actual.NativeName != "宿舍 TUN1" || divergence.Candidate.NativeName != "宿舍 TUN2" {
		t.Fatalf("divergence did not name both native egresses: %+v", divergence)
	}
	if report.Matches[Key(laptop)] != "宿舍 TUN1" {
		t.Fatalf("matching flow did not record the proven egress: %+v", report.Matches)
	}
}

func TestCompareNeverTreatsUnknownNativeReadAsMatch(t *testing.T) {
	flow := shadowFlow("laptop", "笔记本", "境外解析上游", domain.ShadowClassListGroup)
	in := shadowInput(flow)
	in.Candidates[Key(flow)] = domain.ShadowCandidateEgress{EgressID: "tun1", NativeName: "宿舍 TUN1", Table: 102, Mark: 0x12}
	in.ActualErrors[Key(flow)] = "conntrack entry expired"
	report, err := Compare(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Divergences) != 1 || report.Divergences[0].Kind != domain.ShadowDivergenceUnknown ||
		report.Divergences[0].Reason != "conntrack entry expired" || len(report.Matches) != 0 {
		t.Fatalf("an unproven native read was reported as a match: %+v", report)
	}
}

func TestCompareReportsUnpublishedCandidate(t *testing.T) {
	flow := shadowFlow("laptop", "笔记本", "默认", domain.ShadowClassDefault)
	in := shadowInput(flow)
	in.Actual[Key(flow)] = domain.ShadowActualEgress{EgressID: "direct", NativeName: "直连", Probe: "route-get"}
	report, err := Compare(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Divergences) != 1 || report.Divergences[0].Kind != domain.ShadowDivergenceUnpublished {
		t.Fatalf("a flow the version does not select was matched: %+v", report)
	}
}

func TestCompareRejectsActiveModeAndUnboundedInput(t *testing.T) {
	flow := shadowFlow("laptop", "笔记本", "默认", domain.ShadowClassDefault)
	for name, mutate := range map[string]func(*Input){
		"active-mode":     func(in *Input) { in.Mode = domain.ShadowModeActive },
		"no-authority":    func(in *Input) { in.AuthorityID = "" },
		"no-flow":         func(in *Input) { in.Flows = nil },
		"duplicate-flow":  func(in *Input) { in.Flows = append(in.Flows, in.Flows[0]) },
		"bad-class-kind":  func(in *Input) { in.Flows[0].Class.Kind = "hostname" },
		"no-device":       func(in *Input) { in.Flows[0].DeviceID = "" },
		"cross-node":      func(in *Input) { in.Flows[0].NodeID = "other" },
		"invalid-address": func(in *Input) { in.Flows[0].Destination = netip.Addr{} },
	} {
		t.Run(name, func(t *testing.T) {
			in := shadowInput(flow)
			mutate(&in)
			if _, err := Compare(in); err == nil {
				t.Fatal("invalid shadow input was accepted")
			}
		})
	}
}

func TestTableUsesNativeNamesOnly(t *testing.T) {
	laptop := shadowFlow("laptop", "笔记本", "境外解析上游", domain.ShadowClassListGroup)
	nas := shadowFlow("nas", "客厅 NAS", "默认", domain.ShadowClassDefault)
	in := shadowInput(laptop, nas)
	in.Candidates[Key(nas)] = domain.ShadowCandidateEgress{EgressID: "tun2", NativeName: "宿舍 TUN2", Table: 103, Mark: 0x13}
	in.Actual[Key(nas)] = domain.ShadowActualEgress{EgressID: "tun1", NativeName: "宿舍 TUN1", Table: 102, Mark: 0x12, Probe: "route-get"}
	in.Actual[Key(laptop)] = domain.ShadowActualEgress{EgressID: "tun1", NativeName: "宿舍 TUN1", Table: 102, Mark: 0x12, Probe: "route-get"}
	in.Candidates[Key(laptop)] = domain.ShadowCandidateEgress{EgressID: "tun1", NativeName: "宿舍 TUN1", Table: 102, Mark: 0x12}
	report, err := Compare(in)
	if err != nil {
		t.Fatal(err)
	}
	table, err := Table(report)
	if err != nil {
		t.Fatal(err)
	}
	body := string(table)
	for _, want := range []string{"笔记本", "客厅 NAS", "境外解析上游", "宿舍 TUN1", "宿舍 TUN2", "1 处差异"} {
		if !strings.Contains(body, want) {
			t.Fatalf("table is missing %q:\n%s", want, body)
		}
	}
	for _, unwanted := range []string{"laptop", "nas", "tun1", "tun2", "102", "0x12"} {
		if strings.Contains(body, unwanted) {
			t.Fatalf("table leaked internal identifier %q:\n%s", unwanted, body)
		}
	}
	encoded, err := Encode(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"schemaVersion":"switchyard.shadow-report.v1"`) ||
		!strings.Contains(string(encoded), `"kind":"move"`) {
		t.Fatalf("machine report shape changed: %s", encoded)
	}
}
