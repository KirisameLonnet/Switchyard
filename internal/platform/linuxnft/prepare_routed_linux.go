//go:build linux

package linuxnft

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"runtime"
	"slices"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type RoutedLease struct {
	Prerouting BlockLease `json:"prerouting"`
	Forwarding BlockLease `json:"forwarding"`
}

type RoutedPreparation struct {
	Generation uint32 `json:"generation"`
	Prerouting string `json:"preroutingBaseDigest"`
	Forwarding string `json:"forwardingBaseDigest"`
}

type routedAttachment struct {
	lease           BlockLease
	chain           domain.LinuxRouteChain
	hook            string
	batch           []byte
	comment         string
	numericProtocol bool
}

func routedAttachments(nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram) ([2]routedAttachment, error) {
	attachments, err := routedLeaseAttachments(nftPath, tenant, lease, program)
	if err != nil {
		return attachments, err
	}
	forward, pre, err := compiler.RenderLinuxHostRouteNFT(program)
	if err != nil {
		return [2]routedAttachment{}, ErrRoutedProgram
	}
	attachments[0].batch, attachments[1].batch = pre, forward
	return attachments, nil
}

func routedLeaseAttachments(nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram) ([2]routedAttachment, error) {
	var empty [2]routedAttachment
	if tenant == "" || lease.Prerouting.Device != lease.Forwarding.Device || lease.Prerouting.Inode != lease.Forwarding.Inode ||
		lease.Prerouting.Table == lease.Forwarding.Table && lease.Prerouting.Chain == lease.Forwarding.Chain {
		return empty, ErrLease
	}
	attachments := [2]routedAttachment{
		{lease: lease.Prerouting, chain: program.Prerouting, hook: "prerouting"},
		{lease: lease.Forwarding, chain: program.Forwarding, hook: "forward"},
	}
	for _, a := range attachments {
		if !validNFTLease(nftPath, a.lease) || a.lease.TenantID != tenant || a.lease.NodeID != program.NodeID ||
			a.lease.Namespace != program.NamespaceID || a.lease.LeaseID != a.chain.LeaseID ||
			a.lease.Table != a.chain.Table || a.lease.Chain != a.chain.Chain {
			return empty, ErrLease
		}
	}
	if program.DevicePolicy != nil {
		attachments[0].numericProtocol, attachments[1].numericProtocol = true, true
	}
	return attachments, nil
}

// ObserveNeutralRouted proves both owned chains are attached and empty at the
// same nftables generation before their first device policy is prepared.
func ObserveNeutralRouted(ctx context.Context, nftPath, tenant string, lease RoutedLease, identity domain.LinuxRoutedProgram) (RoutedPreparation, error) {
	var empty RoutedPreparation
	attachments, err := routedLeaseAttachments(nftPath, tenant, lease, identity)
	if ctx == nil || err != nil {
		return empty, ErrLease
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Prerouting); err != nil {
		return empty, err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return empty, err
	}
	defer conn.Close()
	state, err := observeRouted(ctx, conn, nftPath, identity.NFTVersion, attachments)
	if err != nil || !state.Prerouting.Installed || !state.Forwarding.Installed {
		return empty, errors.Join(ErrDrift, err)
	}
	return RoutedPreparation{Generation: state.Generation, Prerouting: state.Prerouting.Digest, Forwarding: state.Forwarding.Digest}, nil
}

// PrepareRouted verifies the leased base chains and installs every published
// policy selector group. The classifier references those chains and maps, so a
// version cannot be prepared without them; the structure batch is idempotent.
func PrepareRouted(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram) (RoutedPreparation, error) {
	var empty RoutedPreparation
	if ctx == nil {
		return empty, ErrLease
	}
	attachments, err := routedAttachments(nftPath, tenant, lease, program)
	if err != nil {
		return empty, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Prerouting); err != nil {
		return empty, err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return empty, err
	}
	defer conn.Close()
	generation, err := readGeneration(conn)
	if err != nil {
		return empty, err
	}
	rules, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "ruleset")
	if err != nil {
		return empty, err
	}
	for _, a := range attachments {
		if err := checkChainAttachment(rules, a.lease, program.NFTVersion, a.hook); err != nil {
			return empty, err
		}
		raw, err := a.readChain(ctx, nftPath)
		if err != nil {
			return empty, err
		}
		if routedChainDigest(raw) != a.chain.BaseDigest {
			return empty, ErrDrift
		}
		if a.hook == "forward" && slices.ContainsFunc(program.Routes, domain.LinuxRouteSelection.UsesDynamicNextHop) {
			candidate, err := routedBatch(generation, program, installForwarding)
			if err != nil {
				return empty, err
			}
			if err := validateNFTBatch(conn, candidate); err != nil {
				return empty, errors.Join(ErrCapability, err)
			}
		} else if _, err := runNFT(ctx, nftPath, a.batch, "-j", "--check", "-f", "-"); err != nil {
			return empty, ErrCapability
		}
	}
	after, err := readGeneration(conn)
	if err != nil || generation != after {
		return empty, ErrDrift
	}
	if len(program.Selectors) != 0 {
		// The leased bases are exact and unchanged. Selector structures are
		// independent of them, additive and idempotent, so a repeated prepare
		// converges. Their commit advances the ruleset generation, which is why
		// the returned one is read afterwards: callers confirm what the kernel
		// holds now, not what it held before preparation.
		if err := prepareSelectorStructures(ctx, nftPath, lease, program); err != nil {
			return empty, err
		}
		if generation, err = readGeneration(conn); err != nil {
			return empty, err
		}
	}
	return RoutedPreparation{Generation: generation, Prerouting: program.Prerouting.BaseDigest, Forwarding: program.Forwarding.BaseDigest}, nil
}

func (a routedAttachment) readChain(ctx context.Context, nft string) ([]byte, error) {
	if a.numericProtocol {
		return runNFT(ctx, nft, nil, "-j", "-p", "--", "list", "chain", "inet", a.lease.Table, a.lease.Chain)
	}
	return listRoutedChain(ctx, nft, a.lease)
}

func listRoutedChain(ctx context.Context, nft string, lease BlockLease) ([]byte, error) {
	return runNFT(ctx, nft, nil, "-j", "--", "list", "chain", "inet", lease.Table, lease.Chain)
}

func routedChainDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func ConfirmRoutedGeneration(ctx context.Context, lease RoutedLease, generation uint32) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Prerouting); err != nil {
		return err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	actual, err := readGeneration(conn)
	if err != nil || actual != generation {
		return ErrDrift
	}
	return nil
}
