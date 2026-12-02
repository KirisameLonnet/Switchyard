//go:build linux || freebsd

package agent

import (
	"bytes"
	"context"
	"io"
	"net"
	"os/exec"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

type nativeWireGuardClientSample struct {
	allowed, handshakes []byte
}

// projectNativeWireGuard attaches the optional evidence only to an unambiguous,
// still present interface in the collector's native census.
func projectNativeWireGuard(ctx context.Context, interfaces []NativeInventoryInterface) nativeWireGuardClientSample {
	var empty nativeWireGuardClientSample
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	publicKeys, err := readWireGuardEvidence(ctx, "public-key")
	if err != nil || len(publicKeys) == 0 {
		return empty
	}
	allowed, err := readWireGuardEvidence(ctx, "allowed-ips")
	if err != nil {
		return empty
	}
	stamps, err := readWireGuardEvidence(ctx, "latest-handshakes")
	if err != nil {
		return empty
	}
	evidence, err := inventory.ParseWireGuardEvidence(publicKeys, allowed, stamps)
	if err != nil {
		return empty
	}
	afterKeys, err := readWireGuardEvidence(ctx, "public-key")
	if err != nil || !bytes.Equal(publicKeys, afterKeys) {
		return empty
	}
	afterAllowed, err := readWireGuardEvidence(ctx, "allowed-ips")
	if err != nil || !bytes.Equal(allowed, afterAllowed) {
		return empty
	}
	count := map[string]int{}
	for _, row := range interfaces {
		count[row.Interface.NativeName]++
	}
	latest := time.Now().Add(2 * time.Second).Unix()
	for i := range interfaces {
		row := &interfaces[i]
		item := &row.Interface
		info := evidence[item.NativeName]
		if info == nil || len(info.Peers) == 0 || count[item.NativeName] != 1 || item.Link == domain.InventoryLinkDown {
			continue
		}
		live, err := net.InterfaceByName(item.NativeName)
		if err != nil || live.Index <= 0 || row.kernelIndex != 0 && uint64(live.Index) != uint64(row.kernelIndex) ||
			live.MTU <= 0 || uint64(live.MTU) != uint64(item.MTU) || live.Flags&net.FlagUp == 0 {
			continue
		}
		invalidTime := false
		for _, peer := range info.Peers {
			if peer.LastHandshakeUnix > latest {
				invalidTime = true
				break
			}
		}
		if !invalidTime {
			item.WireGuard = info
		}
	}
	return nativeWireGuardClientSample{allowed: allowed, handshakes: stamps}
}

func readWireGuardEvidence(ctx context.Context, field string) ([]byte, error) {
	switch field {
	case "public-key", "allowed-ips", "latest-handshakes":
	default:
		return nil, inventory.ErrWireGuardEvidence
	}
	command := exec.CommandContext(ctx, "wg", "show", "all", field)
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(stdout, inventory.MaxWireGuardEvidenceBytes+1))
	if err != nil || len(raw) > inventory.MaxWireGuardEvidenceBytes {
		_ = command.Process.Kill()
		_ = command.Wait()
		return nil, inventory.ErrWireGuardEvidence
	}
	if err := command.Wait(); err != nil {
		return nil, err
	}
	return raw, nil
}
