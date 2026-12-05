//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net"
	"reflect"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/openwrt"
)

type openWrtMeshPreflightError struct {
	code string
	err  error
}

func (e openWrtMeshPreflightError) Error() string { return e.code + ": " + e.err.Error() }
func (e openWrtMeshPreflightError) Unwrap() error { return e.err }

func OpenWrtMeshPreflightCode(err error) string {
	var problem openWrtMeshPreflightError
	if errors.As(err, &problem) {
		return problem.code
	}
	return ""
}

// PrepareOpenWrtMeshTerminal proves the requested terminal against the
// live WireGuard peer, kernel return route and reserved fw4 path.
func PrepareOpenWrtMeshTerminal(ctx context.Context, job domain.PolicyPreparationJob, intent domain.ResolvedPolicy,
	management openwrt.ManagementPath, key ed25519.PrivateKey,
) (compiler.OpenWrtPolicyCapabilities, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	p := job.OpenWrtMesh
	if p == nil || !p.Valid() {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalProjection, domain.ErrPolicyPreparation}
	}
	local, err := compiler.OpenWrtMeshLocalCandidate(job)
	if err != nil {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, err}
	}
	var previous openWrtPolicyRecord
	var journal *nodeJournal
	if p.Predecessor != nil || p.LocalNeutral != nil {
		if len(key) != ed25519.PrivateKeySize {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, domain.ErrRouteStagePermit}
		}
		var err error
		journal, err = openNodeJournal(openWrtFW4JournalDir)
		if err != nil {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, err}
		}
		defer journal.close()
		previous, err = readOpenWrtPolicyRecord(journal)
		signer := domain.NodeRecoverySigner{Scope: job.Scope,
			PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if err != nil || previous.Phase != "verified" {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, domain.ErrRouteStagePermit}
		}
		if p.Predecessor != nil {
			if previous.Stage == nil || previous.Stage.Proof == nil || !reflect.DeepEqual(*previous.Stage.Proof, *p.Predecessor) ||
				p.Predecessor.Verify(previous.Stage.Permit, signer) != nil || !reflect.DeepEqual(previous.Plan.Preparation, *p.Prior) ||
				!reflect.DeepEqual(previous.Plan.MeshLocalNeutral, p.LocalNeutral) || !reflect.DeepEqual(previous.Plan.MeshLocalActive, local) {
				return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, domain.ErrRouteStagePermit}
			}
			if p.PFRetirement != nil {
				if err := verifyOpenWrtRetirementPredecessor(ctx, previous, p.PFRetirement, signer); err != nil {
					return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, err}
				}
			}
		} else if err := verifyLocalOpenWrtCheckpoint(ctx, previous, *p.LocalNeutral, local, signer); err != nil {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, err}
		}
	}
	if p.RetireTerminal {
		model, err := compiler.ProjectOpenWrtMeshTerminalRetirement(job)
		if err != nil {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalProjection, err}
		}
		var leases []domain.OpenWrtPolicyRouteLease
		if local != nil {
			leases = local.Paths
		}
		result, err := prepareOpenWrtPolicyCandidate(ctx, intent, model, leases, nil, local)
		if err != nil {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalFirewall, err}
		}
		result.MeshLocalNeutral = p.LocalNeutral
		result.MeshLocalActive = local
		if local != nil {
			result.MeshRetirementOf = compiler.OpenWrtPolicyProgramDigest(p.Prior.Candidate.Program)
		}
		return verifyOpenWrtMeshPreparation(ctx, journal, management, previous, result)
	}
	native, err := openwrt.ReadInventory(ctx)
	if err != nil {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalInterface, err}
	}
	find := func(name string) (openwrt.NetworkInterface, bool) {
		var found openwrt.NetworkInterface
		for _, row := range native.Interfaces {
			if row.Name != name || row.ConfigurationID == "" || row.Runtime == nil || !row.Runtime.Up ||
				row.Runtime.Pending || row.Runtime.Dynamic || !row.Runtime.Available || row.Runtime.L3Device == "" {
				continue
			}
			if found.L3Device != "" {
				return openwrt.NetworkInterface{}, false
			}
			found = *row.Runtime
		}
		return found, found.L3Device != ""
	}
	ingress, inOK := find(p.IngressNetwork)
	egress, outOK := find(p.EgressNetwork)
	if !inOK || !outOK || ingress.Protocol != "wireguard" || ingress.L3Device == egress.L3Device {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalInterface, openwrt.ErrRoutedLease}
	}
	dev, err := net.InterfaceByName(ingress.L3Device)
	if err != nil || dev.Index <= 0 || dev.MTU <= 0 || dev.Flags&net.FlagUp == 0 {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalInterface, openwrt.ErrRoutedLease}
	}
	exit, err := net.InterfaceByName(egress.L3Device)
	if err != nil || exit.Index <= 0 || exit.Flags&net.FlagUp == 0 {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalInterface, openwrt.ErrRoutedLease}
	}
	peerOK := func() bool {
		item := []NativeInventoryInterface{{Interface: domain.InventoryInterface{NativeName: dev.Name, MTU: uint32(dev.MTU)}}}
		projectNativeWireGuard(ctx, item)
		wire := item[0].Interface.WireGuard
		if wire == nil {
			return false
		}
		best, selected, recent := -1, "", false
		for _, peer := range wire.Peers {
			for _, prefix := range peer.AllowedIPs {
				if !prefix.Contains(p.Source) || prefix.Bits() < best {
					continue
				}
				if prefix.Bits() == best && selected != peer.PublicKeyDigest {
					return false
				}
				best, selected = prefix.Bits(), peer.PublicKeyDigest
				recent = time.Since(time.Unix(peer.LastHandshakeUnix, 0)) <= domain.InventoryWireGuardHandshakeLifetime
			}
		}
		return selected == p.PeerDigest && recent
	}
	if !peerOK() {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalPeer, openwrt.ErrRoutedReply}
	}
	reply, err := inventory.QueryLocalFIB(ctx, inventory.LocalFIBQuery{Source: p.Destination, Destination: p.Source,
		IngressIfIndex: uint32(exit.Index), ExpectedIfIndex: uint32(dev.Index), ExpectedTable: 254})
	if err != nil || reply.Status != inventory.LocalFIBMatch || reply.Route.Gateway.IsValid() {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalReturn, openwrt.ErrRoutedReply}
	}
	model, leases, err := compiler.ProjectOpenWrtMeshTerminalProgram(job, dev.Name, reply.Route.Destination)
	if err != nil {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalProjection, err}
	}
	if !openWrtMeshTerminalUsesExit(leases, p.LocalRoutes, exit.Name) {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalLease, openwrt.ErrRoutedLease}
	}
	result, err := prepareOpenWrtPolicyCandidate(ctx, intent, model, leases, nil, local)
	if err != nil {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalFirewall, err}
	}
	if !peerOK() {
		return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalPeer, openwrt.ErrRoutedReply}
	}
	result.MeshLocalNeutral = p.LocalNeutral
	result.MeshLocalActive = local
	result.PFRetirement = p.PFRetirement
	return verifyOpenWrtMeshPreparation(ctx, journal, management, previous, result)
}

func openWrtMeshTerminalUsesExit(leases []domain.OpenWrtPolicyRouteLease, localRoutes uint32, device string) bool {
	// The compiler puts independent leases first, then the selected terminal,
	// then any other retained mesh routes.
	return uint64(localRoutes) < uint64(len(leases)) && leases[localRoutes].Path.Native.Egress == device
}

func verifyOpenWrtMeshPreparation(ctx context.Context, journal *nodeJournal, management openwrt.ManagementPath,
	previous openWrtPolicyRecord, result compiler.OpenWrtPolicyCapabilities,
) (compiler.OpenWrtPolicyCapabilities, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	if previous.Result != nil {
		rules := previous.Result.Rules
		if result.PFRetirement != nil {
			var found bool
			rules, found = matchOpenWrtRetirementPredecessor(previous, result.PFRetirement)
			if !found {
				return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, openwrt.ErrFW4FragmentConflict}
			}
		}
		if result.Preparation.Expected.DefinitionsDigest != rules.DefinitionsDigest ||
			result.Preparation.PriorForwardDigest != rules.ForwardDigest || result.Preparation.PriorClassifierDigest != rules.ClassifierDigest {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, openwrt.ErrFW4FragmentConflict}
		}
	}
	if journal == nil {
		if err := VerifyOpenWrtPolicyExecution(ctx, management, result.Preparation); err != nil {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalManagement, err}
		}
	} else {
		if err := requireOpenWrtWatch(journal); err != nil {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalCheckpoint, err}
		}
		if _, err := verifyOpenWrtPolicyManagement(ctx, management, result.Preparation, previous.Management); err != nil {
			return empty, openWrtMeshPreflightError{domain.OpenWrtTerminalManagement, err}
		}
	}
	result.EnrolledExecutionVerified = true
	return result, nil
}
