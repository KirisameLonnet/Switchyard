//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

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
	Collector        agent.LinuxInventoryCollector    `json:"collector"`
}

func runNodeLinuxInventory(args []string, out io.Writer) error {
	return runNodeNativeInventory("node-linux-inventory", args, out)
}

func runNodeOpenWrtInventory(args []string, out io.Writer) error {
	return runNodeNativeInventory("node-openwrt-inventory", args, out)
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
	source := domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: config.SourceKey}
	kind := v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK
	collect := config.Collector.Collect
	if command == "node-openwrt-inventory" {
		source.Kind = domain.InventoryOpenWrtNetifd
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD
		collect = (agent.OpenWrtInventoryCollector{Linux: config.Collector}).Collect
	}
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
	signer := domain.NodeRecoverySigner{Scope: config.Scope.NodeRecoveryScope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	transport := agent.InventoryReporterTransport{
		Cursor: func(ctx context.Context) (domain.InventoryObservationCursor, error) {
			response, err := client.GetInventoryCursor(ctx, &v1.GetInventoryCursorRequest{IngressPointId: config.Scope.IngressPointID,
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
				if err != nil || !bytes.Equal(raw, canonical) || proof.Verify(id, signer) != nil || proof.Observation.Scope != config.Scope || proof.Observation.Source != source || cursor.NodeBootID == "" {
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
	proof, err := reporter.ReportInventory(ctx, key, transport, collect)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(proof)
}
