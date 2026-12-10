//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow"
	"switchyard/internal/platform/shadowmode"
)

// nodeEgressShadowConfig is one shadow round: the scope, the candidate the
// published version selects, and the device classes to measure. Native names
// are ephemeral, so a candidate names its egress by published ID.
type nodeEgressShadowConfig struct {
	Scope      domain.NodeRecoveryScope `json:"scope"`
	Authority  string                   `json:"authorityId"`
	Epoch      string                   `json:"epoch"`
	Generation uint64                   `json:"generation"`
	// Namespace names the network namespace handle to read, conventionally
	// /run/netns/<name>. The node's own namespace is used when it is empty.
	Namespace string                  `json:"namespace,omitempty"`
	Classes   []nodeEgressShadowClass `json:"classes"`
	Report    string                  `json:"report,omitempty"`
	Table     string                  `json:"table,omitempty"`
}

type nodeEgressShadowClass struct {
	Device      string                 `json:"device"`
	Kind        domain.ShadowClassKind `json:"kind"`
	Name        string                 `json:"name"`
	Source      string                 `json:"source"`
	Destination string                 `json:"destination"`
	Candidate   string                 `json:"candidate"`
	Table       uint32                 `json:"table"`
}

// runNodeEgressShadow performs one shadow round. It sets the process write gate
// to shadow before reading anything, so no executor in this process can write
// native state while the report describes it as observed.
func runNodeEgressShadow(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-egress-shadow", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "config", "")
	if err := flags.Parse(args); err != nil || !file.set || flags.NArg() != 0 {
		return errors.New("usage: switchyard node-egress-shadow --config FILE")
	}
	var config nodeEgressShadowConfig
	if readAuthorizeInput(file.value, &config, 256<<10) != nil {
		return errors.New("invalid private shadow configuration")
	}
	if config.Scope.TenantID == "" || config.Scope.NodeID == "" || config.Scope.NamespaceID == "" ||
		config.Authority == "" || config.Epoch == "" || config.Generation == 0 ||
		len(config.Classes) == 0 || len(config.Classes) > 256 {
		return errors.New("invalid private shadow configuration")
	}
	// The mode is set first: a failure after this point still leaves the process
	// unable to write, which is the safe direction.
	if err := shadowmode.Set(domain.ShadowModeShadow); err != nil {
		return err
	}
	input := egressshadow.Input{Mode: domain.ShadowModeShadow, TenantID: config.Scope.TenantID,
		NodeID: config.Scope.NodeID, NamespaceID: config.Scope.NamespaceID,
		AuthorityID: config.Authority, Epoch: config.Epoch, Generation: config.Generation, Now: time.Now(),
		Candidates: map[string]domain.ShadowCandidateEgress{}, Actual: map[string]domain.ShadowActualEgress{},
		ActualErrors: map[string]string{}}
	seen := make(map[string]bool, len(config.Classes))
	for _, class := range config.Classes {
		flow, err := shadowFlow(config, class)
		if err != nil {
			return err
		}
		key := egressshadow.Key(flow)
		if seen[key] {
			return errors.New("duplicate shadow class")
		}
		seen[key] = true
		input.Flows = append(input.Flows, flow)
		input.Candidates[key] = domain.ShadowCandidateEgress{EgressID: class.Candidate, NativeName: class.Candidate}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		probe := egressshadow.Probe{Device: class.Device, Source: flow.Source,
			Destination: flow.Destination, Table: class.Table}
		var actual domain.ShadowActualEgress
		if config.Namespace != "" {
			actual, err = egressshadow.ObserveProbeInNamespace(config.Namespace, probe, publishedEgress)
		} else {
			actual, err = egressshadow.ObserveProbe(ctx, probe, publishedEgress)
		}
		cancel()
		if err != nil {
			// An unproven egress is reported unknown; it never counts as a match.
			input.ActualErrors[key] = err.Error()
			continue
		}
		input.Actual[key] = actual
	}
	report, err := egressshadow.Compare(input)
	if err != nil {
		return err
	}
	encoded, err := egressshadow.Encode(report)
	if err != nil {
		return err
	}
	if config.Report != "" {
		if err := writeShadowOutput(config.Report, append(encoded, '\n')); err != nil {
			return err
		}
	}
	table, err := egressshadow.Table(report)
	if err != nil {
		return err
	}
	if config.Table != "" {
		if err := writeShadowOutput(config.Table, table); err != nil {
			return err
		}
	}
	_, err = out.Write(table)
	return err
}

func shadowFlow(config nodeEgressShadowConfig, class nodeEgressShadowClass) (domain.ShadowFlow, error) {
	source, sourceErr := domain.ParseShadowAddress(class.Source)
	destination, destinationErr := domain.ParseShadowAddress(class.Destination)
	if class.Device == "" || !class.Kind.Valid() || class.Name == "" || class.Candidate == "" ||
		sourceErr != nil || destinationErr != nil {
		return domain.ShadowFlow{}, errors.New("invalid shadow class")
	}
	return domain.ShadowFlow{TenantID: config.Scope.TenantID, NodeID: config.Scope.NodeID,
		NamespaceID: config.Scope.NamespaceID, DeviceID: class.Device, DeviceName: class.Device,
		Class:  domain.ShadowClass{Kind: class.Kind, NativeName: class.Name},
		Source: source, Destination: destination}, nil
}

// publishedEgress keeps the native name as the reported egress. The caller's
// candidate never participates, so a shadow report cannot confirm itself.
func publishedEgress(nativeName string) (string, bool) { return nativeName, nativeName != "" }

// writeShadowOutput writes the report as a private file, so a report that names
// the node's actual egresses is never world-readable.
func writeShadowOutput(path string, content []byte) error {
	if path == "" || len(content) == 0 || len(content) > 4<<20 {
		return errors.New("invalid shadow output")
	}
	return os.WriteFile(path, content, 0o600)
}
