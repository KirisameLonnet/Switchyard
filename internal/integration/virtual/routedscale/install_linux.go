//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const (
	tenant    = "scale-test"
	scope     = "data"
	roles     = 50
	authority = "scale-test-authority"
)

var network = []struct {
	family                                   domain.PathAddressFamily
	name, originFormat, destination, gateway string
	sourceNetwork, destinationNetwork        string
	blockedDestination                       string
}{
	{domain.PathIPv4, "tcp4", "192.0.2.%d", "198.51.100.80", "198.51.100.1", "192.0.2.0/24", "198.51.100.0/24", "198.51.100.81"},
	{domain.PathIPv6, "tcp6", "2001:db8:1::%d", "2001:db8:2::80", "2001:db8:2::1", "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:2::81"},
}

func sha(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func run(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s %v: %w: %s", name, args, err, output)
	}
	return output, nil
}

func compileNode(ctx context.Context, node, nft string) ([]byte, string, error) {
	version, err := run(ctx, nil, nft, "--version")
	if err != nil {
		return nil, "", err
	}
	fields := strings.Fields(string(version))
	if len(fields) < 2 {
		return nil, "", errors.New("nftables version absent")
	}
	pre, err := run(ctx, nil, nft, "-j", "--", "list", "chain", "inet", "scale_data", "managed_pre")
	if err != nil {
		return nil, "", err
	}
	guard, err := run(ctx, nil, nft, "-j", "--", "list", "chain", "inet", "scale_data", "managed_guard")
	if err != nil {
		return nil, "", err
	}

	var ingresses, witnesses, egresses []map[string]any
	var destinations []string
	for _, family := range network {
		destination := netip.MustParseAddr(family.destination)
		destinations = append(destinations, netip.PrefixFrom(destination, destination.BitLen()).String())
		egresses = append(egresses, map[string]any{"id": "exit", "leaseId": "exit-" + family.name, "interface": "chosen", "routingContextId": "table-101",
			"gateway": destination, "mark": 18, "mask": 255, "table": 101, "lookupPriority": 100, "terminalPriority": 110})
		for i := 2; i < roles+2; i++ {
			source := netip.MustParseAddr(fmt.Sprintf(family.originFormat, i))
			sourceHost := netip.PrefixFrom(source, source.BitLen())
			role := fmt.Sprintf("%s-role-%02d", node, i-1)
			ingresses = append(ingresses, map[string]any{"tenantId": tenant, "nodeId": node, "namespaceId": scope,
				"subjectId": role, "interface": "lan", "sources": []netip.Prefix{sourceHost}})
			path := nativeFixturePath(node, family.family, source, destination, netip.MustParseAddr(family.gateway),
				netip.MustParsePrefix(family.sourceNetwork), netip.MustParsePrefix(family.destinationNetwork))
			witnesses = append(witnesses, map[string]any{"namespaceId": scope, "subjectId": role, "egressId": "exit", "path": path})
		}
	}
	rows := []struct {
		kind    domain.SnapshotKind
		content any
	}{
		{domain.SnapshotIntent, map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": tenant, "defaultAction": map[string]string{"kind": "block"},
			"addressGroups": []string{}, "rules": []map[string]any{{"id": "target", "order": 1, "match": map[string]any{"destinations": destinations},
				"action": map[string]string{"kind": "route", "egress": "exit"}}}}},
		{domain.SnapshotInventory, map[string]any{"schemaVersion": compiler.LinuxHostInventorySchema, "complete": true, "ingress": ingresses, "witnesses": witnesses}},
		{domain.SnapshotCapabilities, map[string]any{"schemaVersion": compiler.LinuxHostCapabilitiesSchema, "nodes": []map[string]any{
			{"nodeId": node, "namespaceId": scope, "ownerTenant": tenant, "nftVersion": fields[1],
				"prerouting": domain.LinuxRouteChain{Table: "scale_data", Chain: "managed_pre", LeaseID: "classify", BaseDigest: sha(pre)},
				"forwarding": domain.LinuxRouteChain{Table: "scale_data", Chain: "managed_guard", LeaseID: "guard", BaseDigest: sha(guard)},
				"egresses":   egresses},
		}}},
		{domain.SnapshotSources, map[string]any{"schemaVersion": "switchyard.compile-rule-sources.v1", "tenantId": tenant, "sources": []string{}}},
	}
	snapshots := make([]domain.Snapshot, 0, len(rows))
	for _, row := range rows {
		raw, err := json.Marshal(row.content)
		if err != nil {
			return nil, "", err
		}
		snapshots = append(snapshots, domain.Snapshot{Kind: row.kind, Version: "scale-v1", Digest: sha(raw), Content: raw})
	}
	backend, err := compiler.ReleaseCompilerVersion(snapshots[2])
	if err != nil {
		return nil, "", err
	}
	return compiler.CompileArtifact(tenant, backend, snapshots)
}

func nativeFixturePath(node string, family domain.PathAddressFamily, source, destination, replyGateway netip.Addr,
	sourceNetwork, destinationNetwork netip.Prefix,
) domain.PathWitnessInput {
	state := func(id, location, device, table, packet string) domain.ForwardingState {
		return domain.ForwardingState{ID: id, TenantID: tenant, Family: family, NodeID: location, IngressInterfaceID: device, RoutingContextID: table, PacketContextID: packet}
	}
	ref := domain.PathSnapshotRef{SourceID: node + "-fixture", Version: "scale-v1", Digest: sha([]byte(node + "-fixture"))}
	direction := func(from, to domain.ForwardingState, dev string, prefix, connected netip.Prefix, gateway netip.Addr) (domain.DirectionalPathInput, []domain.PathHopObservation) {
		selected := domain.ForwardingSelection{StateID: from.ID, NextStateID: to.ID, Kind: domain.ForwardSelected, RouteID: from.ID + "-route",
			NextHopID: from.ID + "-next", OutgoingInterfaceID: dev, LinkID: "isolated-link"}
		trace := domain.DirectionalPathInput{StartStateID: from.ID, GoalStateID: to.ID, Snapshot: ref, Complete: true,
			States: []domain.ForwardingState{from, to}, Selections: []domain.ForwardingSelection{selected}}
		return trace, []domain.PathHopObservation{{Selection: selected, ReceivingInterfaceID: to.IngressInterfaceID, Link: domain.PathLinkIP,
			SelectedPrefix: prefix, ConnectedPrefix: connected, Gateway: gateway, OutgoingMTU: 1500, IncomingMTU: 1500}}
	}
	defaultRoute := netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	if destination.Is4() {
		defaultRoute = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	forward, forwardHops := direction(state("ingress", node, "lan", "table-101", "original"),
		state("target", node+"-target", "server", "main", "original"), "chosen", defaultRoute, destinationNetwork, destination)
	back, returnHops := direction(state("target-reply", node+"-target", "lo", "main", "reply"),
		state("router-reply", node, "chosen", "main", "reply"), "server", sourceNetwork, destinationNetwork, replyGateway)
	return domain.PathWitnessInput{
		Trace:              domain.PathTraceInput{TenantID: tenant, Family: family, Forward: forward, Return: back},
		IngressSourceRange: netip.PrefixFrom(source, source.BitLen()), ForwardHops: forwardHops, ReturnHops: returnHops,
		PacketContexts: []domain.PathPacketContext{{ID: "original", Source: source, Destination: destination, Length: 1500},
			{ID: "reply", Source: destination, Destination: source, Length: 1500}},
	}
}

func install(ctx context.Context, work, node, mode string) error {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return err
	}
	releaseFile := filepath.Join(work, "release.json")
	hashFile := filepath.Join(work, "plan-hash")
	if mode == "compile" {
		raw, hash, err := compileNode(ctx, node, nft)
		if err != nil {
			return err
		}
		if err := os.WriteFile(releaseFile, raw, 0600); err != nil {
			return err
		}
		return os.WriteFile(hashFile, []byte(hash), 0600)
	}
	raw, err := os.ReadFile(releaseFile)
	if err != nil {
		return err
	}
	hash, err := os.ReadFile(hashFile)
	if err != nil {
		return err
	}
	projected, err := compiler.VerifyLinuxHostArtifact(raw, tenant, node, scope, string(hash))
	if err != nil {
		return err
	}
	program := projected.Plan.Program
	if len(program.Routes) != 2*roles || len(program.ManagedSources) != 2*roles {
		return errors.New("release did not compile all fifty dual-stack roles")
	}
	if mode == "baseline" {
		for _, batch := range [][]byte{projected.Plan.ForwardingNFT, projected.Plan.PreroutingNFT} {
			if _, err := run(ctx, batch, nft, "-j", "-f", "-"); err != nil {
				return err
			}
		}
		return nil
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &ns); err != nil {
		return err
	}
	lease := func(chain domain.LinuxRouteChain, hook string, priority int) linuxnft.BlockLease {
		return linuxnft.BlockLease{TenantID: tenant, NodeID: node, Namespace: scope, Device: uint64(ns.Dev), Inode: ns.Ino, Table: chain.Table,
			Chain: chain.Chain, HookChain: hook, LeaseID: chain.LeaseID, Priority: priority}
	}
	executor := agent.RoutedExecutor{JournalDirectory: filepath.Join(work, "journal"), NFTPath: nft, ReturnTable: unix.RT_TABLE_MAIN,
		Leases: linuxnft.RoutedLease{Prerouting: lease(program.Prerouting, "classify", -150), Forwarding: lease(program.Forwarding, "guard", 0)}}
	if err := os.Mkdir(executor.JournalDirectory, 0700); err != nil {
		return err
	}
	permit := domain.RoutedPlanPermit{TenantID: tenant, NodeID: node, NamespaceID: scope, OperationID: node + "-operation", AuthorityEpoch: "scale-v1",
		AuthorityGeneration: 1, NodeFence: 1, ReleaseResourceID: node, ReleaseWorkID: node + "-work", TargetRevision: 1, InputGeneration: 1,
		PlanHash: string(hash), ArtifactDigest: sha(raw), ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		Leases: domain.RoutedPlanLeases{Prerouting: program.Prerouting.LeaseID, Forwarding: program.Forwarding.LeaseID, Egresses: []string{"exit-tcp4", "exit-tcp6"}}}
	start := time.Now()
	result, err := executor.ApplyRouted(ctx, func(context.Context) (agent.RoutedAssignment, error) {
		return agent.RoutedAssignment{Permit: permit, Program: program}, compiler.VerifyLinuxHostNodeArtifact(projected, tenant, node, scope, permit.PlanHash)
	})
	if err != nil {
		return fmt.Errorf("install shipped routed executor: %w", err)
	}
	elapsed := time.Since(start)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(private)
	signed, err := domain.SignRoutedInstallation(domain.RoutedInstallation{SchemaVersion: domain.RoutedReceiptVersion, AuthorityID: authority,
		Permit: result.Permit, GuardDigest: result.GuardDigest, ClassifierDigest: result.ClassifierDigest, RouteDigest: result.RouteDigest}, private)
	if err != nil {
		return err
	}
	signer := domain.NodeRecoverySigner{Scope: permit.RecoveryScope(), PublicKey: base64.RawURLEncoding.EncodeToString(public)}
	if err := signed.Verify(authority, signer); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"node": node, "installNanos": elapsed.Nanoseconds(), "routes": len(program.Routes),
		"managedSourcePrefixes": len(program.ManagedSources), "signer": signer, "signed": signed})
}
