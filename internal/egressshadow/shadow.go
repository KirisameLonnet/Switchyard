// Package egressshadow compares what the node actually does with what the
// candidate published version would do. It is pure calculation: the caller
// supplies native read evidence and the candidate's published selection, so the
// same evidence always produces the same report.
//
// A divergence is never inferred from configuration text. When the native read
// cannot prove an egress, the class is reported unknown instead of matching.
package egressshadow

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"switchyard/internal/domain"
)

var ErrEgressShadow = errors.New("invalid egress shadow input")

// Key identifies one device and destination class inside the node's scope.
func Key(flow domain.ShadowFlow) string {
	return strings.Join([]string{flow.TenantID, flow.NodeID, flow.NamespaceID, flow.DeviceID,
		string(flow.Class.Kind), flow.Class.NativeName}, "\x00")
}

// Input is one shadow round. Candidates and Actual are keyed by Key; a missing
// candidate is a flow the published version does not select, a missing actual
// is a native read that could not prove an egress.
type Input struct {
	Mode        domain.ShadowMode
	TenantID    string
	NodeID      string
	NamespaceID string
	AuthorityID string
	Epoch       string
	Generation  uint64
	Now         time.Time
	Flows       []domain.ShadowFlow
	Candidates  map[string]domain.ShadowCandidateEgress
	Actual      map[string]domain.ShadowActualEgress
	// ActualErrors keeps the native read error text per key for the report.
	ActualErrors map[string]string
}

func (in Input) valid() bool {
	if in.Mode != domain.ShadowModeShadow || in.TenantID == "" || in.NodeID == "" || in.NamespaceID == "" ||
		in.AuthorityID == "" || in.Epoch == "" || in.Generation == 0 || in.Now.IsZero() || len(in.Flows) == 0 {
		return false
	}
	seen := make(map[string]bool, len(in.Flows))
	for _, flow := range in.Flows {
		key := Key(flow)
		if flow.TenantID != in.TenantID || flow.NodeID != in.NodeID || flow.NamespaceID != in.NamespaceID ||
			flow.DeviceID == "" || flow.DeviceName == "" || !flow.Class.Kind.Valid() ||
			!flow.Source.IsValid() || !flow.Destination.IsValid() || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

// Compare returns the shadow report. Every flow appears once in Flows; only
// flows whose candidate differs from the proven actual are divergences.
func Compare(in Input) (domain.ShadowReport, error) {
	var empty domain.ShadowReport
	if !in.valid() {
		return empty, ErrEgressShadow
	}
	report := domain.ShadowReport{SchemaVersion: domain.ShadowReportVersion, Mode: in.Mode,
		TenantID: in.TenantID, NodeID: in.NodeID, NamespaceID: in.NamespaceID,
		AuthorityID: in.AuthorityID, Epoch: in.Epoch, Generation: in.Generation,
		ObservedAt: in.Now.UTC().Format(time.RFC3339Nano),
		Flows:      append([]domain.ShadowFlow{}, in.Flows...), Divergences: []domain.ShadowDivergence{},
		Matches: make(map[string]string, len(in.Flows))}
	sort.Slice(report.Flows, func(i, j int) bool { return Key(report.Flows[i]) < Key(report.Flows[j]) })
	for _, flow := range report.Flows {
		key := Key(flow)
		candidate, published := in.Candidates[key]
		actual, proven := in.Actual[key]
		divergence := domain.ShadowDivergence{Flow: flow}
		switch {
		case !published:
			divergence.Kind = domain.ShadowDivergenceUnpublished
			divergence.Reason = "the published version selects no egress for this class"
		case !proven:
			divergence.Kind = domain.ShadowDivergenceUnknown
			divergence.Candidate = &candidate
			divergence.Reason = in.ActualErrors[key]
			if divergence.Reason == "" {
				divergence.Reason = "the native read proved no egress"
			}
		case candidate.EgressID != actual.EgressID:
			divergence.Kind = domain.ShadowDivergenceMove
			divergence.Candidate, divergence.Actual = &candidate, &actual
		default:
			report.Matches[key] = actual.NativeName
			continue
		}
		report.Divergences = append(report.Divergences, divergence)
	}
	return report, nil
}

// Encode returns the machine-readable report.
func Encode(report domain.ShadowReport) ([]byte, error) {
	if report.SchemaVersion != domain.ShadowReportVersion || report.Mode != domain.ShadowModeShadow {
		return nil, ErrEgressShadow
	}
	return json.Marshal(report)
}

// Table renders the report for an operator with the device, class and egress
// native names. Internal identifiers are not printed.
func Table(report domain.ShadowReport) ([]byte, error) {
	if report.SchemaVersion != domain.ShadowReportVersion {
		return nil, ErrEgressShadow
	}
	var out strings.Builder
	fmt.Fprintf(&out, "影子运行 %s · %s/%s\n", report.ObservedAt, report.NodeID, report.NamespaceID)
	fmt.Fprintf(&out, "设备\t目的类别\t实际出口\t候选出口\t差异\n")
	for _, flow := range report.Flows {
		divergence := findDivergence(report.Divergences, Key(flow))
		actual, candidate := "-", "-"
		if divergence != nil {
			if divergence.Actual != nil {
				actual = divergence.Actual.NativeName
			}
			if divergence.Candidate != nil {
				candidate = divergence.Candidate.NativeName
			}
			fmt.Fprintf(&out, "%s\t%s\t%s\t%s\t%s\n", flow.DeviceName, flow.Class.NativeName, actual, candidate,
				divergenceLabel(*divergence))
			continue
		}
		// A flow without a divergence matched its candidate egress.
		if match, ok := report.Matches[Key(flow)]; ok {
			actual = match
			candidate = match
		}
		fmt.Fprintf(&out, "%s\t%s\t%s\t%s\t一致\n", flow.DeviceName, flow.Class.NativeName, actual, candidate)
	}
	fmt.Fprintf(&out, "合计 %d 个类别，%d 处差异\n", len(report.Flows), len(report.Divergences))
	return []byte(out.String()), nil
}

func findDivergence(divergences []domain.ShadowDivergence, key string) *domain.ShadowDivergence {
	for i := range divergences {
		if Key(divergences[i].Flow) == key {
			return &divergences[i]
		}
	}
	return nil
}

func divergenceLabel(divergence domain.ShadowDivergence) string {
	switch divergence.Kind {
	case domain.ShadowDivergenceMove:
		return "候选会选择另一出口"
	case domain.ShadowDivergenceUnknown:
		if divergence.Reason != "" {
			return "无法证明实际出口：" + divergence.Reason
		}
		return "无法证明实际出口"
	case domain.ShadowDivergenceUnpublished:
		return "版本未选择出口"
	}
	return "未知差异"
}
