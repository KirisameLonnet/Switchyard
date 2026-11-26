//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
	"switchyard/internal/platform/linuxroute"
)

func (e RoutedExecutor) PrepareLinuxRouteReturn(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformLinux) || !e.stagedRouteLeasesMatch(permit.Target.Scope) {
		return domain.SignedRouteStageReceipt{}, domain.ErrRouteStagePermit
	}
	return PrepareRouteReturn(ctx, e.JournalDirectory, permit, key, authorize, e.observeLinuxRouteReturn)
}

func (e RoutedExecutor) RefreshLinuxRouteReturn(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformLinux) || !e.stagedRouteLeasesMatch(permit.Target.Scope) {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	return RefreshRouteReturn(ctx, e.JournalDirectory, permit, key, authorize, e.observeLinuxRouteReturn)
}

func (e RoutedExecutor) observeLinuxRouteReturn(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, error) {
	plan := artifact.Linux
	if plan == nil || plan.Return == nil || e.ReturnTable != plan.Return.Table ||
		!stageLeaseMatchesChain(e.Leases.Prerouting, plan.Program.Prerouting) ||
		!stageLeaseMatchesChain(e.Leases.Forwarding, plan.Program.Forwarding) {
		return "", linuxroute.ErrReturnPath
	}
	return linuxroute.InspectReturnProgram(ctx, plan.Program, *plan.Return, e.Leases.Prerouting.Device, e.Leases.Prerouting.Inode)
}

func (e RoutedExecutor) stagedRouteLeasesMatch(scope domain.NodeRecoveryScope) bool {
	in, out := e.Leases.Prerouting, e.Leases.Forwarding
	return in.TenantID == scope.TenantID && out.TenantID == scope.TenantID &&
		in.NodeID == scope.NodeID && out.NodeID == scope.NodeID &&
		in.Namespace == scope.NamespaceID && out.Namespace == scope.NamespaceID &&
		in.Device != 0 && in.Device == out.Device && in.Inode != 0 && in.Inode == out.Inode
}

func stageLeaseMatchesChain(lease linuxnft.BlockLease, chain domain.LinuxRouteChain) bool {
	return lease.LeaseID == chain.LeaseID && lease.Table == chain.Table && lease.Chain == chain.Chain
}
