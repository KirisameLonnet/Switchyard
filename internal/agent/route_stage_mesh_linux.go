//go:build linux

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/linuxroute"
)

func (e RoutedExecutor) observeLinuxMeshReturn(ctx context.Context, paths []compiler.LinuxMeshReturnPath) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return inventory.ObserveStableLocalRouting(ctx, func() error {
		var ns unix.Stat_t
		lease := e.Leases.Prerouting
		if unix.Stat("/proc/thread-self/ns/net", &ns) != nil || uint64(ns.Dev) != lease.Device || ns.Ino != lease.Inode {
			return linuxroute.ErrScope
		}
		before, err := meshReturnFilter(ctx, lease.Table, e.Leases.Forwarding.Table)
		if err != nil {
			return err
		}
		for _, path := range paths {
			if err := checkLinuxMeshReturn(ctx, path); err != nil {
				return err
			}
		}
		after, err := meshReturnFilter(ctx, lease.Table, e.Leases.Forwarding.Table)
		if err != nil || !bytes.Equal(before, after) {
			return linuxroute.ErrReturnPath
		}
		return nil
	})
}

func checkLinuxMeshReturn(ctx context.Context, path compiler.LinuxMeshReturnPath) error {
	in, errIn := net.InterfaceByName(path.Ingress)
	out, errOut := net.InterfaceByName(path.Egress)
	probe := LinuxForwardingProbe{Source: path.Source, Destination: path.Destination, Ingress: path.Ingress}
	if errIn != nil || errOut != nil || in.Flags&net.FlagUp == 0 || out.Flags&net.FlagUp == 0 || !linuxForwardingEnabled(probe, path.Ingress) {
		return linuxroute.ErrReturnPath
	}
	const mainTable = 254
	result, err := inventory.QueryLocalFIB(ctx, inventory.LocalFIBQuery{Source: path.Source, Destination: path.Destination,
		IngressIfIndex: uint32(in.Index), ExpectedTable: mainTable, ExpectedIfIndex: uint32(out.Index)})
	if err != nil || result.Status != inventory.LocalFIBMatch || result.Route.Destination != path.Prefix || result.Route.Gateway != path.Gateway {
		return linuxroute.ErrReturnPath
	}
	return nil
}

// Honor the existing non-translated path while allowing the owned nftables
// classification and guard rules to appear between stage checks.
func meshReturnFilter(ctx context.Context, ownedTables ...string) ([]byte, error) {
	for _, file := range []string{"/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"} {
		raw, err := os.ReadFile(file)
		if err != nil && !errors.Is(err, os.ErrNotExist) || len(bytes.TrimSpace(raw)) != 0 {
			return nil, linuxroute.ErrReturnPath
		}
	}
	raw, err := runForwardProbe(ctx, "nft", "-j", "-s", "list", "ruleset")
	var ruleset struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err != nil || json.Unmarshal(raw, &ruleset) != nil || len(ruleset.NFTables) == 0 {
		return nil, linuxroute.ErrReturnPath
	}
	for _, item := range ruleset.NFTables {
		chain := item["chain"]
		if len(chain) != 0 {
			var hook struct{ Type, Hook, Table string }
			if json.Unmarshal(chain, &hook) != nil || hook.Type == "nat" || hook.Hook != "" && !slices.Contains(ownedTables, hook.Table) {
				return nil, linuxroute.ErrReturnPath
			}
		}
		var rule struct {
			Table string
			Expr  []map[string]json.RawMessage
		}
		if content := item["rule"]; len(content) != 0 {
			if json.Unmarshal(content, &rule) != nil || !slices.Contains(ownedTables, rule.Table) {
				return nil, linuxroute.ErrReturnPath
			}
			for _, expression := range rule.Expr {
				for kind := range expression {
					if slices.Contains([]string{"snat", "dnat", "masquerade", "redirect", "tproxy", "queue", "xt", "fwd", "dup"}, kind) {
						return nil, linuxroute.ErrReturnPath
					}
				}
			}
		}
	}
	return raw, nil
}
