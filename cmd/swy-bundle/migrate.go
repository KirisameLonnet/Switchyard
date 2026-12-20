package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow"
	"switchyard/internal/egressshadow/offline"
	"switchyard/internal/takeoverbundle"
)

// MigrationSummary is the machine-readable combined report written by
// `swy-bundle migrate`. It contains only structural counts, identifiers and
// reasons — never secrets, keys or raw bundle paths.
type MigrationSummary struct {
	SchemaVersion        string                       `json:"schemaVersion"`
	GeneratedAt          string                       `json:"generatedAt"`
	Topology             takeoverbundle.TopologyMode  `json:"topology"`
	TenantID             string                       `json:"tenantId"`
	IntentSHA256         string                       `json:"intentSha256"`
	InternalDestinations []string                     `json:"internalDestinations"`
	ReturnRoutes         []takeoverbundle.ReturnRoute `json:"returnRoutes"`
	Nodes                []MigrationNodeShadowSummary `json:"nodes"`
	TotalClasses         int                          `json:"totalClasses"`
	Consistent           int                          `json:"consistent"`
	Divergent            int                          `json:"divergent"`
	Unknown              int                          `json:"unknown"`
	Warnings             []string                     `json:"warnings,omitempty"`
	Notes                []string                     `json:"notes,omitempty"`
}

// MigrationNodeShadowSummary summarises one node's offline shadow comparison.
type MigrationNodeShadowSummary struct {
	Node           string                      `json:"node"`
	Role           string                      `json:"role"`
	BundleProvided bool                        `json:"bundleProvided"`
	TotalClasses   int                         `json:"totalClasses"`
	Consistent     int                         `json:"consistent"`
	Divergent      int                         `json:"divergent"`
	Unknown        int                         `json:"unknown"`
	Divergences    []MigrationDivergenceDetail `json:"divergences,omitempty"`
	Report         domain.ShadowReport         `json:"-"`
}

// MigrationDivergenceDetail captures a single divergent or unknown class.
type MigrationDivergenceDetail struct {
	Device    string                      `json:"device"`
	Class     string                      `json:"class"`
	Kind      domain.ShadowDivergenceKind `json:"kind"`
	Actual    string                      `json:"actual,omitempty"`
	Candidate string                      `json:"candidate,omitempty"`
	Reason    string                      `json:"reason,omitempty"`
}

func runMigrate(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("migrate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	topology := flags.String("topology", string(takeoverbundle.TopologyAuto), "topology mode: auto|two-node|four-node")
	tenant := flags.String("tenant", "default", "tenant ID for switchyard.intent.v1")
	authority := flags.String("authority", "migration-offline", "authority ID for shadow reports")
	epoch := flags.String("epoch", "offline-1", "epoch for shadow reports")
	generation := flags.Uint64("generation", 1, "generation for shadow reports")
	downstreamSubnet := flags.String("downstream-subnet", takeoverbundle.DefaultDownstreamSubnet, "un-NATed downstream OPNsense subnet (two-node)")
	downstreamNextHop := flags.String("downstream-next-hop", takeoverbundle.DefaultDownstreamNextHop, "downstream OPNsense next-hop IP (two-node)")
	wrtdormPath := flags.String("wrtdorm", "", "wrtdorm export bundle (raw or redacted)")
	opnsensePath := flags.String("opnsense", "", "opnsense export bundle (raw or redacted)")
	lxc110Path := flags.String("lxc110", "", "lxc110 (linux-exit) export bundle (raw or redacted)")
	ct120Path := flags.String("ct120", "", "ct120 export bundle (raw or redacted)")
	outDir := flags.String("out-dir", "", "directory to write intent.json, topology.json, shadow-<node>.json and reports")
	intentOut := flags.String("intent-out", "", "optional explicit output path for switchyard.intent.v1 JSON")
	reportOut := flags.String("report-out", "", "optional explicit output path for migration-report.json")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("usage: swy-bundle migrate [-topology auto|two-node|four-node] [-tenant ID] [-wrtdorm FILE] [-opnsense FILE] [-lxc110 FILE] [-ct120 FILE] [-out-dir DIR] [-intent-out FILE] [-report-out FILE]")
	}

	bundles := map[string]*takeoverbundle.Bundle{}
	for _, spec := range []struct {
		name string
		path string
	}{
		{"wrtdorm", *wrtdormPath},
		{"opnsense", *opnsensePath},
		{"lxc110", *lxc110Path},
		{"ct120", *ct120Path},
	} {
		if spec.path == "" {
			continue
		}
		b, err := readBundleFile(spec.path)
		if err != nil {
			return fmt.Errorf("%s bundle: %w", spec.name, err)
		}
		bundles[spec.name] = b
	}
	if len(bundles) == 0 {
		return errors.New("at least one bundle (-wrtdorm, -opnsense, -lxc110 or -ct120) is required")
	}

	plan, summary, err := executeMigration(takeoverbundle.MigrationOptions{
		Topology:          takeoverbundle.TopologyMode(*topology),
		TenantID:          *tenant,
		AuthorityID:       *authority,
		Epoch:             *epoch,
		Generation:        *generation,
		DownstreamSubnet:  *downstreamSubnet,
		DownstreamNextHop: *downstreamNextHop,
		Bundles:           bundles,
	}, time.Now().UTC())
	if err != nil {
		return err
	}

	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o700); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(*outDir, "intent.json"), plan.IntentJSON); err != nil {
			return err
		}
		topoBytes, err := json.MarshalIndent(plan, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(*outDir, "topology.json"), append(topoBytes, '\n')); err != nil {
			return err
		}
		nodeNames := make([]string, 0, len(plan.ShadowConfigs))
		for n := range plan.ShadowConfigs {
			nodeNames = append(nodeNames, n)
		}
		sort.Strings(nodeNames)
		for _, n := range nodeNames {
			cfgBytes, err := json.MarshalIndent(plan.ShadowConfigs[n], "", "  ")
			if err != nil {
				return err
			}
			if err := writeFile(filepath.Join(*outDir, "shadow-"+n+".json"), append(cfgBytes, '\n')); err != nil {
				return err
			}
		}
		for _, ns := range summary.Nodes {
			if ns.Report.SchemaVersion == "" {
				continue
			}
			repBytes, err := egressshadow.Encode(ns.Report)
			if err != nil {
				return err
			}
			if err := writeFile(filepath.Join(*outDir, "shadow-report-"+ns.Node+".json"), append(repBytes, '\n')); err != nil {
				return err
			}
		}
		sumBytes, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(*outDir, "migration-report.json"), append(sumBytes, '\n')); err != nil {
			return err
		}
	}
	if *intentOut != "" {
		if err := writeFile(*intentOut, plan.IntentJSON); err != nil {
			return err
		}
	}
	if *reportOut != "" {
		sumBytes, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFile(*reportOut, append(sumBytes, '\n')); err != nil {
			return err
		}
	}

	printMigrationSummary(stdout, summary)
	return nil
}

func readBundleFile(path string) (*takeoverbundle.Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return takeoverbundle.Read(f)
}

func executeMigration(opts takeoverbundle.MigrationOptions, now time.Time) (*takeoverbundle.MigrationPlan, MigrationSummary, error) {
	plan, err := takeoverbundle.BuildMigration(opts)
	if err != nil {
		return nil, MigrationSummary{}, err
	}

	summary := MigrationSummary{
		SchemaVersion:        "switchyard.migration-report.v1",
		GeneratedAt:          now.UTC().Format(time.RFC3339Nano),
		Topology:             plan.Topology,
		TenantID:             plan.TenantID,
		IntentSHA256:         plan.IntentSHA256,
		InternalDestinations: append([]string(nil), plan.InternalDestinations...),
		ReturnRoutes:         append([]takeoverbundle.ReturnRoute(nil), plan.ReturnRoutes...),
		Warnings:             append([]string(nil), plan.Warnings...),
		Notes:                append([]string(nil), plan.Notes...),
	}

	for _, nodeInfo := range plan.Nodes {
		cfg, hasCfg := plan.ShadowConfigs[nodeInfo.Node]
		if !hasCfg || len(cfg.Classes) == 0 {
			summary.Nodes = append(summary.Nodes, MigrationNodeShadowSummary{
				Node:           nodeInfo.Node,
				Role:           nodeInfo.Role,
				BundleProvided: nodeInfo.BundleProvided,
			})
			continue
		}

		var snapshot *offline.Snapshot
		var snapshotErr error
		bundle := opts.Bundles[nodeInfo.Node]
		if bundle == nil {
			snapshotErr = fmt.Errorf("bundle not provided for %s", nodeInfo.Node)
		} else {
			snapshot, snapshotErr = offline.FromBundle(bundle)
		}

		report, err := compareMigrationBundle(cfg, snapshot, snapshotErr, now)
		if err != nil {
			return nil, MigrationSummary{}, fmt.Errorf("%s shadow compare: %w", nodeInfo.Node, err)
		}

		ns := MigrationNodeShadowSummary{
			Node:           nodeInfo.Node,
			Role:           nodeInfo.Role,
			BundleProvided: nodeInfo.BundleProvided,
			TotalClasses:   len(report.Flows),
			Consistent:     len(report.Matches),
			Report:         report,
		}
		for _, div := range report.Divergences {
			detail := MigrationDivergenceDetail{
				Device: div.Flow.DeviceName,
				Class:  div.Flow.Class.NativeName,
				Kind:   div.Kind,
				Reason: div.Reason,
			}
			if div.Actual != nil {
				detail.Actual = div.Actual.NativeName
			}
			if div.Candidate != nil {
				detail.Candidate = div.Candidate.NativeName
			}
			switch div.Kind {
			case domain.ShadowDivergenceUnknown:
				ns.Unknown++
			default:
				ns.Divergent++
			}
			ns.Divergences = append(ns.Divergences, detail)
		}
		summary.Nodes = append(summary.Nodes, ns)
		summary.TotalClasses += ns.TotalClasses
		summary.Consistent += ns.Consistent
		summary.Divergent += ns.Divergent
		summary.Unknown += ns.Unknown
	}

	return plan, summary, nil
}

// compareMigrationBundle is like compareBundle, except a candidate marked
// "unpublished" is omitted from input.Candidates so egressshadow.Compare
// reports ShadowDivergenceUnpublished instead of a bogus egress move.
func compareMigrationBundle(config takeoverbundle.ShadowConfig, snapshot *offline.Snapshot, snapshotErr error, now time.Time) (domain.ShadowReport, error) {
	if config.Scope.TenantID == "" || config.Scope.NodeID == "" || config.Scope.NamespaceID == "" ||
		config.Authority == "" || config.Epoch == "" || config.Generation == 0 ||
		len(config.Classes) == 0 || len(config.Classes) > 256 {
		return domain.ShadowReport{}, errors.New("invalid shadow configuration")
	}
	input := egressshadow.Input{
		Mode:         domain.ShadowModeShadow,
		TenantID:     config.Scope.TenantID,
		NodeID:       config.Scope.NodeID,
		NamespaceID:  config.Scope.NamespaceID,
		AuthorityID:  config.Authority,
		Epoch:        config.Epoch,
		Generation:   config.Generation,
		Now:          now,
		Candidates:   map[string]domain.ShadowCandidateEgress{},
		Actual:       map[string]domain.ShadowActualEgress{},
		ActualErrors: map[string]string{},
	}
	seen := map[string]bool{}
	for _, class := range config.Classes {
		source, sourceErr := domain.ParseShadowAddress(class.Source)
		destination, destinationErr := domain.ParseShadowAddress(class.Destination)
		if class.Device == "" || !class.Kind.Valid() || class.Name == "" || class.Candidate == "" ||
			sourceErr != nil || destinationErr != nil {
			return domain.ShadowReport{}, errors.New("invalid shadow class")
		}
		flow := domain.ShadowFlow{
			TenantID:    config.Scope.TenantID,
			NodeID:      config.Scope.NodeID,
			NamespaceID: config.Scope.NamespaceID,
			DeviceID:    class.Device,
			DeviceName:  class.Device,
			Class:       domain.ShadowClass{Kind: class.Kind, NativeName: class.Name},
			Source:      source,
			Destination: destination,
		}
		key := egressshadow.Key(flow)
		if seen[key] {
			return domain.ShadowReport{}, errors.New("duplicate shadow class")
		}
		seen[key] = true
		input.Flows = append(input.Flows, flow)
		if class.Candidate != "unpublished" {
			input.Candidates[key] = domain.ShadowCandidateEgress{EgressID: class.Candidate, NativeName: class.Candidate}
		}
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

func printMigrationSummary(w io.Writer, s MigrationSummary) {
	fmt.Fprintf(w, "migration topology=%s tenant=%s intent_sha256=%s\n", s.Topology, s.TenantID, s.IntentSHA256)
	fmt.Fprintf(w, "internal_destinations=%v\n", s.InternalDestinations)
	for _, rr := range s.ReturnRoutes {
		fmt.Fprintf(w, "return_route node=%s prefix=%s via=%s dev=%s\n", rr.Node, rr.Prefix, rr.Via, rr.Device)
	}
	for _, n := range s.Nodes {
		fmt.Fprintf(w, "node=%s role=%s bundle=%t total=%d consistent=%d divergent=%d unknown=%d\n",
			n.Node, n.Role, n.BundleProvided, n.TotalClasses, n.Consistent, n.Divergent, n.Unknown)
		for _, d := range n.Divergences {
			fmt.Fprintf(w, "  %s %s/%s actual=%q candidate=%q reason=%q\n", d.Kind, d.Device, d.Class, d.Actual, d.Candidate, d.Reason)
		}
	}
	fmt.Fprintf(w, "summary total=%d consistent=%d divergent=%d unknown=%d\n", s.TotalClasses, s.Consistent, s.Divergent, s.Unknown)
	for _, warn := range s.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warn)
	}
}
