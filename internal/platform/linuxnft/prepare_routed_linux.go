//go:build linux

package linuxnft

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"runtime"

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

func PrepareRouted(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram) (RoutedPreparation, error) {
	var empty RoutedPreparation
	if ctx == nil || tenant == "" || lease.Prerouting.Device != lease.Forwarding.Device || lease.Prerouting.Inode != lease.Forwarding.Inode {
		return empty, ErrLease
	}
	forward, pre, err := compiler.RenderLinuxHostRouteNFT(program)
	if err != nil {
		return empty, ErrInvalidProgram
	}
	attachments := []struct {
		lease BlockLease
		chain domain.LinuxRouteChain
		hook  string
		batch []byte
	}{
		{lease.Prerouting, program.Prerouting, "prerouting", pre},
		{lease.Forwarding, program.Forwarding, "forward", forward},
	}
	for _, a := range attachments {
		if !validNFTLease(nftPath, a.lease) || a.lease.TenantID != tenant || a.lease.NodeID != program.NodeID ||
			a.lease.Namespace != program.NamespaceID || a.lease.LeaseID != a.chain.LeaseID ||
			a.lease.Table != a.chain.Table || a.lease.Chain != a.chain.Chain {
			return empty, ErrLease
		}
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
		raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "chain", "inet", a.lease.Table, a.lease.Chain)
		if err != nil {
			return empty, err
		}
		digest := sha256.Sum256(raw)
		if hex.EncodeToString(digest[:]) != a.chain.BaseDigest {
			return empty, ErrDrift
		}
		if _, err := runNFT(ctx, nftPath, a.batch, "-j", "--check", "-f", "-"); err != nil {
			return empty, ErrCapability
		}
	}
	after, err := readGeneration(conn)
	if err != nil || generation != after {
		return empty, ErrDrift
	}
	return RoutedPreparation{Generation: generation, Prerouting: program.Prerouting.BaseDigest, Forwarding: program.Forwarding.BaseDigest}, nil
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
