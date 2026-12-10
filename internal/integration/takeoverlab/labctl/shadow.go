//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow"
)

// shadowClass is one destination class the replica publishes for comparison.
// It maps a device's traffic to the egress the candidate version selects; the
// actual egress is always read from the kernel, never derived from rules here.
type shadowClass struct {
	Device string `json:"device"`
	Node   string `json:"node"`
	// Namespace names the network namespace handle to read. It defaults to the
	// replica namespace for Node, and lets an operator measure a device whose
	// namespace is not a plain replica namespace.
	Namespace   string                 `json:"namespace,omitempty"`
	Kind        domain.ShadowClassKind `json:"kind"`
	Name        string                 `json:"name"`
	Source      string                 `json:"source"`
	Destination string                 `json:"destination"`
	Candidate   string                 `json:"candidate"`
	EgressID    string                 `json:"egressId"`
	NativeName  string                 `json:"nativeName"`
	Table       uint32                 `json:"table"`
	Mark        uint32                 `json:"mark"`
}

// shadowPlan is the candidate per device and destination class. The actual
// egress is never read from this file: it is read from the kernel.
type shadowPlan struct {
	Classes []shadowClass `json:"classes"`
}

// LoadShadowPlan reads the candidate classes. It refuses a document that is not
// a bounded class list, so a malformed plan cannot drive an unbounded run.
func LoadShadowPlan(path string) (*shadowPlan, error) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 1<<20 {
		return nil, errors.New("cannot read the shadow plan")
	}
	var plan shadowPlan
	if json.Unmarshal(raw, &plan) != nil || len(plan.Classes) == 0 || len(plan.Classes) > 256 {
		return nil, errors.New("invalid shadow plan")
	}
	return &plan, nil
}

// shadow proves each actual egress with a native read and prints the divergence
// report. It never writes native state.
func shadow(t *Topology, classes []shadowClass, jsonOut, tableOut string) error {
	if len(classes) == 0 || len(classes) > 256 {
		return errors.New("invalid shadow plan")
	}
	plan := shadowPlan{Classes: classes}
	in := egressshadow.Input{Mode: domain.ShadowModeShadow, TenantID: "tenant", NodeID: "dorm",
		NamespaceID: "root", AuthorityID: "authority", Epoch: "epoch-1", Generation: 1, Now: time.Now()}
	in.Candidates, in.Actual, in.ActualErrors = map[string]domain.ShadowCandidateEgress{}, map[string]domain.ShadowActualEgress{}, map[string]string{}
	seen := map[string]bool{}
	for _, class := range plan.Classes {
		if class.Device == "" || class.Node == "" || !class.Kind.Valid() || class.Name == "" ||
			!isGlobalAddress(class.Destination) || class.Candidate == "" {
			return errors.New("invalid shadow class")
		}
		key := class.Device + "\x00" + class.Node + "\x00" + string(class.Kind) + "\x00" + class.Name
		if seen[key] {
			return fmt.Errorf("duplicate shadow class %q", class.Name)
		}
		seen[key] = true
		flow := domain.ShadowFlow{TenantID: "tenant", NodeID: "dorm", NamespaceID: "root",
			DeviceID: class.Device, DeviceName: class.Device, Class: domain.ShadowClass{Kind: class.Kind, NativeName: class.Name},
			Source: netip.MustParseAddr(class.Source), Destination: netip.MustParseAddr(class.Destination)}
		in.Flows = append(in.Flows, flow)
		groupKey := egressshadow.Key(flow)
		in.Candidates[groupKey] = domain.ShadowCandidateEgress{EgressID: class.EgressID,
			NativeName: class.NativeName, Table: class.Table, Mark: class.Mark}
		actual, err := observeShadowEgress(t, class)
		if err != nil {
			in.ActualErrors[groupKey] = err.Error()
			continue
		}
		in.Actual[groupKey] = actual
	}
	report, err := egressshadow.Compare(in)
	if err != nil {
		return err
	}
	encoded, err := egressshadow.Encode(report)
	if err != nil {
		return err
	}
	if jsonOut != "" {
		if err := os.WriteFile(jsonOut, append(encoded, '\n'), 0o600); err != nil {
			return err
		}
	}
	table, err := egressshadow.Table(report)
	if err != nil {
		return err
	}
	if tableOut != "" {
		if err := os.WriteFile(tableOut, table, 0o600); err != nil {
			return err
		}
	}
	fmt.Print(string(table))
	return nil
}

// observeShadowEgress proves the egress with a native read only: the node's own
// ruleset supplies the mark and a kernel lookup supplies the path. The candidate
// egress never participates, so the observation cannot confirm itself.
func observeShadowEgress(t *Topology, class shadowClass) (domain.ShadowActualEgress, error) {
	namespace := class.Namespace
	if namespace == "" {
		namespace = nsName(t, class.Node)
	}
	return egressshadow.ObserveProbeInNamespace("/run/netns/"+namespace, egressshadow.Probe{
		Device:      class.Device,
		Source:      netip.MustParseAddr(class.Source),
		Destination: netip.MustParseAddr(class.Destination),
		Table:       class.Table,
	}, func(nativeName string) (string, bool) {
		// The published egress is resolved from the replica's own exit list, never
		// from the candidate in the plan.
		for _, e := range t.Exits {
			if e.Node == class.Node && e.Interface == nativeName {
				return e.Name, true
			}
		}
		return "", false
	})
}

func isGlobalAddress(value string) bool {
	addr, err := netip.ParseAddr(value)
	return err == nil && addr.IsValid() && !addr.IsUnspecified() && !addr.IsLoopback()
}
