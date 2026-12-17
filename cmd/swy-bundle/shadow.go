package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow"
	"switchyard/internal/egressshadow/offline"
	"switchyard/internal/takeoverbundle"
)

// shadowConfig mirrors the private configuration of `switchyard
// node-egress-shadow`, minus the namespace: the bundle replaces the kernel.
type shadowConfig struct {
	Scope      domain.NodeRecoveryScope `json:"scope"`
	Authority  string                   `json:"authorityId"`
	Epoch      string                   `json:"epoch"`
	Generation uint64                   `json:"generation"`
	Classes    []shadowClass            `json:"classes"`
	Report     string                   `json:"report,omitempty"`
	Table      string                   `json:"table,omitempty"`
}

type shadowClass struct {
	Device      string                 `json:"device"`
	Kind        domain.ShadowClassKind `json:"kind"`
	Name        string                 `json:"name"`
	Source      string                 `json:"source"`
	Destination string                 `json:"destination"`
	Candidate   string                 `json:"candidate"`
}

func runShadow(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("shadow", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	bundlePath := flags.String("bundle", "", "export bundle")
	configPath := flags.String("config", "", "shadow configuration")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *bundlePath == "" || *configPath == "" {
		return errors.New("usage: swy-bundle shadow -bundle FILE -config FILE")
	}
	raw, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	var config shadowConfig
	if json.Unmarshal(raw, &config) != nil {
		return errors.New("invalid shadow configuration")
	}
	file, err := os.Open(*bundlePath)
	if err != nil {
		return err
	}
	defer file.Close()
	bundle, err := takeoverbundle.Read(file)
	if err != nil {
		return err
	}
	snapshot, snapshotErr := offline.FromBundle(bundle)
	report, err := compareBundle(config, snapshot, snapshotErr, time.Now())
	if err != nil {
		return err
	}
	encoded, err := egressshadow.Encode(report)
	if err != nil {
		return err
	}
	if config.Report != "" {
		if err := writeFile(config.Report, append(encoded, '\n')); err != nil {
			return err
		}
	}
	table, err := egressshadow.Table(report)
	if err != nil {
		return err
	}
	if config.Table != "" {
		if err := writeFile(config.Table, table); err != nil {
			return err
		}
	}
	_, err = stdout.Write(table)
	return err
}

// compareBundle runs the shadow comparison with the bundle as the node's actual
// state. A bundle that cannot be replayed at all reports every class unknown,
// never a match.
func compareBundle(config shadowConfig, snapshot *offline.Snapshot, snapshotErr error, now time.Time) (domain.ShadowReport, error) {
	if config.Scope.TenantID == "" || config.Scope.NodeID == "" || config.Scope.NamespaceID == "" ||
		config.Authority == "" || config.Epoch == "" || config.Generation == 0 ||
		len(config.Classes) == 0 || len(config.Classes) > 256 {
		return domain.ShadowReport{}, errors.New("invalid shadow configuration")
	}
	input := egressshadow.Input{Mode: domain.ShadowModeShadow, TenantID: config.Scope.TenantID,
		NodeID: config.Scope.NodeID, NamespaceID: config.Scope.NamespaceID,
		AuthorityID: config.Authority, Epoch: config.Epoch, Generation: config.Generation, Now: now,
		Candidates: map[string]domain.ShadowCandidateEgress{}, Actual: map[string]domain.ShadowActualEgress{},
		ActualErrors: map[string]string{}}
	seen := map[string]bool{}
	for _, class := range config.Classes {
		source, sourceErr := domain.ParseShadowAddress(class.Source)
		destination, destinationErr := domain.ParseShadowAddress(class.Destination)
		if class.Device == "" || !class.Kind.Valid() || class.Name == "" || class.Candidate == "" ||
			sourceErr != nil || destinationErr != nil {
			return domain.ShadowReport{}, errors.New("invalid shadow class")
		}
		flow := domain.ShadowFlow{TenantID: config.Scope.TenantID, NodeID: config.Scope.NodeID,
			NamespaceID: config.Scope.NamespaceID, DeviceID: class.Device, DeviceName: class.Device,
			Class:  domain.ShadowClass{Kind: class.Kind, NativeName: class.Name},
			Source: source, Destination: destination}
		key := egressshadow.Key(flow)
		if seen[key] {
			return domain.ShadowReport{}, errors.New("duplicate shadow class")
		}
		seen[key] = true
		input.Flows = append(input.Flows, flow)
		input.Candidates[key] = domain.ShadowCandidateEgress{EgressID: class.Candidate, NativeName: class.Candidate}
		if snapshotErr != nil {
			input.ActualErrors[key] = snapshotErr.Error()
			continue
		}
		actual, err := snapshot.Observe(offline.Probe{Device: class.Device, Source: source, Destination: destination},
			func(name string) (string, bool) { return name, name != "" })
		if err != nil {
			input.ActualErrors[key] = err.Error()
			continue
		}
		input.Actual[key] = actual
	}
	return egressshadow.Compare(input)
}
