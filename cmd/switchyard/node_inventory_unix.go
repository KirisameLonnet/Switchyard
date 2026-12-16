//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type nodeInventoryConfig struct {
	Authority        blockAuthorityConfig             `json:"authority"`
	Scope            domain.InventoryObservationScope `json:"scope"`
	SourceKey        string                           `json:"sourceKey"`
	Receiver         nodeReceiptEndpoint              `json:"receiver"`
	JournalDirectory string                           `json:"journalDirectory"`
	Collector        json.RawMessage                  `json:"collector"`
	DNSRuntime       []agent.DNSRuntimeResolverConfig `json:"dnsRuntime,omitempty"`
	InstalledDNSFrom string                           `json:"installedDnsFrom,omitempty"`
}

// runNodeInventoryInspect performs the same native read as the signed node
// reporter without requiring a controller connection. It changes no config,
// role or policy and does not claim an authoritative installation result.
func runNodeInventoryInspect(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-inventory-inspect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path singleArgument
	flags.Var(&path, "config", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !path.set {
		return errors.New("usage: switchyard node-inventory-inspect --config FILE")
	}
	var config struct {
		Platform  string          `json:"platform"`
		Collector json.RawMessage `json:"collector"`
	}
	if readAuthorizeInput(path.value, &config, 128<<10) != nil {
		return errors.New("invalid private inventory inspection configuration")
	}
	command := ""
	switch config.Platform {
	case "linux":
		command = "node-linux-inventory"
	case "openwrt":
		command = "node-openwrt-inventory"
	case "opnsense":
		command = "node-opnsense-inventory"
	default:
		return agent.ErrInventoryReporter
	}
	if err := checkNodePlatform(command); err != nil {
		return err
	}
	collector, err := nativeInventoryInspectionConfig(config.Collector)
	if err != nil {
		return err
	}
	_, _, collect, err := nativeInventoryCollector(command, domain.NodeRecoveryScope{}, collector)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	census, err := collect(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(census)
}

func decodeInventoryCollector(raw []byte, target any) error {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return agent.ErrInventoryReporter
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return agent.ErrInventoryReporter
	}
	return nil
}

func runNodeNativeInventory(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path, signKey singleArgument
	flags.Var(&path, "config", "")
	flags.Var(&signKey, "sign-key", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !path.set || !signKey.set {
		return errors.New("usage: switchyard " + command + " --config FILE --sign-key FILE")
	}
	var config nodeInventoryConfig
	if readAuthorizeInput(path.value, &config, 128<<10) != nil || !config.Scope.Valid() {
		return errors.New("invalid private inventory configuration")
	}
	sourceKind, kind, collect, err := nativeInventoryCollector(command, config.Scope.NodeRecoveryScope, config.Collector)
	if err != nil {
		return err
	}
	if config.InstalledDNSFrom != "" && (sourceKind != domain.InventoryLinuxNetlink || len(config.DNSRuntime) != 0) {
		return errors.New("the installed DNS manifest source requires Linux and cannot be combined with explicit DNS versions")
	}
	source := domain.InventorySource{Kind: sourceKind, NativeKey: config.SourceKey}
	if !source.Valid() {
		return domain.ErrInventoryObservation
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	authority, _, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	key, err := readRoutedSigningKey(ctx, authority, config.Scope.NodeRecoveryScope, signKey.value)
	if err != nil {
		return err
	}
	defer clear(key)
	id, generation, err := authority.ActiveReceiptAuthority(ctx)
	if err != nil {
		return err
	}
	connection, err := openNodeReceiptConnection(config.Receiver)
	if err != nil {
		return err
	}
	defer connection.Close()
	client := v1.NewNodeInventoryServiceClient(connection)
	reporter := agent.InventoryReporter{JournalDirectory: config.JournalDirectory, Scope: config.Scope, Source: source,
		AuthorityID: id, AuthorityEpoch: config.Authority.Recovery.Epoch, AuthorityGeneration: generation}
	var installedDNS []domain.DNSRuntimeObservation
	if config.InstalledDNSFrom != "" || sourceKind == domain.InventoryOpenWrtNetifd || sourceKind == domain.InventoryOPNsenseConfigd {
		// Read the route journal before the inventory reporter takes its own
		// lock. Some initial installations use the same private directory.
		diagnose, finish := context.WithTimeout(ctx, 5*time.Second)
		installedDNS = collectInstalledDNSRuntime(diagnose, reporter, key, config.InstalledDNSFrom)
		finish()
	}
	transport := inventoryReportTransport(client, reporter, kind, key)
	proof, err := reporter.ReportInventory(ctx, key, transport, func(ctx context.Context) (agent.NativeInventoryCensus, error) {
		census, err := collect(ctx)
		if err != nil {
			return census, err
		}
		if config.InstalledDNSFrom != "" || len(installedDNS) != 0 {
			census.DNSRuntime = installedDNS
		} else if len(config.DNSRuntime) != 0 {
			diagnose, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			census.DNSRuntime = agent.CollectDNSRuntime(diagnose, config.Scope, sourceKind, config.DNSRuntime)
		}
		return census, nil
	})
	var platform domain.NodeEnrollmentPlatform
	switch command {
	case "node-linux-inventory":
		platform = domain.NodeEnrollmentPlatform("linux")
	case "node-openwrt-inventory":
		platform = domain.NodeEnrollmentPlatform("openwrt")
	case "node-opnsense-inventory":
		platform = domain.NodeEnrollmentPlatform("opnsense")
	}
	pollNodeNativeImport(ctx, connection, config.Scope.NodeRecoveryScope, platform)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(proof)
}

func pollNodeNativeImport(ctx context.Context, connection grpc.ClientConnInterface, scope domain.NodeRecoveryScope, platform domain.NodeEnrollmentPlatform) {
	if platform == "" {
		return
	}
	poll, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := agent.PollNativePolicyImport(poll, v1.NewNativePolicyImportNodeServiceClient(connection), scope, platform); err != nil && status.Code(err) != codes.Unimplemented {
		fmt.Fprintln(os.Stderr, "native policy inspection:", err)
	}
}

func inventoryReportTransport(client v1.NodeInventoryServiceClient, reporter agent.InventoryReporter, kind v1.InventorySourceKind, key ed25519.PrivateKey) agent.InventoryReporterTransport {
	source := reporter.Source
	id := reporter.AuthorityID
	signer := domain.NodeRecoverySigner{Scope: reporter.Scope.NodeRecoveryScope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	return agent.InventoryReporterTransport{
		Cursor: func(ctx context.Context) (domain.InventoryObservationCursor, error) {
			response, err := client.GetInventoryCursor(ctx, &v1.GetInventoryCursorRequest{IngressPointId: reporter.Scope.IngressPointID,
				SourceKind: kind, SourceKey: source.NativeKey})
			if err != nil {
				return domain.InventoryObservationCursor{}, err
			}
			cursor := domain.InventoryObservationCursor{NodeBootID: response.GetNodeBootId(), PreviousNodeBootID: response.GetPreviousNodeBootId()}
			if cursor.NodeBootID != "" && !domain.ValidInventoryBootID(cursor.NodeBootID) || cursor.PreviousNodeBootID != "" && !domain.ValidInventoryBootID(cursor.PreviousNodeBootID) ||
				cursor.NodeBootID == "" && cursor.PreviousNodeBootID != "" {
				return cursor, domain.ErrInventoryObservation
			}
			if raw := response.GetSignedObservation(); len(raw) != 0 {
				var proof domain.SignedInventoryObservation
				if len(raw) > agent.InventoryEnvelopeStorageLimit || json.Unmarshal(raw, &proof) != nil {
					return cursor, domain.ErrInventoryObservation
				}
				canonical, err := json.Marshal(proof)
				if err != nil || !bytes.Equal(raw, canonical) || proof.Verify(id, signer) != nil || proof.Observation.Scope != reporter.Scope || proof.Observation.Source != source || cursor.NodeBootID == "" {
					return cursor, domain.ErrInventoryObservation
				}
				cursor.LastObservation = &proof
			}
			return cursor, nil
		},
		Record: func(ctx context.Context, proof domain.SignedInventoryObservation) error {
			raw, err := json.Marshal(proof)
			if err != nil {
				return err
			}
			response, err := client.RecordInventoryObservation(ctx, &v1.RecordInventoryObservationRequest{SignedObservation: raw})
			if err != nil {
				return err
			}
			if response.GetSnapshotHash() != proof.Observation.SnapshotHash || response.GetSequence() != proof.Observation.Sequence {
				return domain.ErrInventoryObservation
			}
			return nil
		},
	}
}
