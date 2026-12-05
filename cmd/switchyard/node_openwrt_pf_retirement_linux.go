//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func followOpenWrtPFRetirement(ctx context.Context, client v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	managementPath func(context.Context) (openwrt.ManagementPath, error), key ed25519.PrivateKey,
) (bool, error) {
	claim, stop := context.WithTimeout(ctx, 3*time.Second)
	reply, err := client.ClaimPFScopeRetirementPeer(claim, &v1.ClaimPFScopeRetirementPeerRequest{})
	stop()
	if status.Code(err) == codes.NotFound || status.Code(err) == codes.Unimplemented {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	var peer domain.PFScopeRetirementPeer
	var permit domain.PFScopeRetirementPeerPermit
	if json.Unmarshal(reply.GetPeer(), &peer) != nil || json.Unmarshal(reply.GetPermit(), &permit) != nil ||
		peer.Scope != scope || permit.Peer != scope || peer.Activation == nil || !permit.ValidAt(time.Now()) {
		return true, domain.ErrRouteStagePermit
	}
	expires, err := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	if err != nil {
		return true, domain.ErrRouteStagePermit
	}
	work, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	management, err := managementPath(work)
	if err != nil {
		return true, err
	}
	proof, err := agent.ExecuteOpenWrtPFRetirement(work, management, peer.Activation.Receipt.Permit, permit, peer, key,
		func(ctx context.Context, expected domain.PFScopeRetirementPeerPermit) error {
			raw, err := json.Marshal(expected)
			if err != nil {
				return err
			}
			recheck, canceled := context.WithTimeout(ctx, 3*time.Second)
			defer canceled()
			confirmed, err := client.ClaimPFScopeRetirementPeer(recheck, &v1.ClaimPFScopeRetirementPeerRequest{ExpectedPermit: raw})
			if err != nil {
				return err
			}
			if !bytes.Equal(confirmed.GetPeer(), reply.GetPeer()) || !bytes.Equal(confirmed.GetPermit(), reply.GetPermit()) {
				return domain.ErrRouteStagePermit
			}
			return nil
		})
	if err != nil {
		return true, err
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return true, err
	}
	report, closeReport := context.WithTimeout(ctx, 3*time.Second)
	defer closeReport()
	_, err = client.RecordPFScopeRetirementPeer(report, &v1.RecordPFScopeRetirementPeerRequest{SignedReadback: raw})
	return true, err
}
