//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxroute"
)

func (e RoutedExecutor) PrepareLinuxRouteEgress(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformLinux) || !e.stagedRouteLeasesMatch(permit.Target.Scope) {
		return domain.SignedRouteStageReceipt{}, domain.ErrRouteStagePermit
	}
	return prepareRouteStage(ctx, e.JournalDirectory, domain.PrepareEgress, permit, key, authorize, e.observeLinuxRouteEgress,
		func(ctx context.Context, journal *nodeJournal, artifact compiler.StagedRouteNodeArtifact) error {
			return e.provisionLinuxMeshEgress(ctx, journal, permit, authorize, artifact)
		})
}

func (e RoutedExecutor) RefreshLinuxRouteEgress(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformLinux) || !e.stagedRouteLeasesMatch(permit.Target.Scope) {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	return refreshReadOnlyRouteStage(ctx, e.JournalDirectory, domain.PrepareEgress, permit, key, authorize, e.observeLinuxRouteEgress)
}

func (e RoutedExecutor) observeLinuxRouteEgress(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, error) {
	plan := artifact.Linux
	prerouting, forwarding := e.Leases.Prerouting, e.Leases.Forwarding
	if plan == nil || !stageLeaseMatchesChain(prerouting, plan.Program.Prerouting) || !stageLeaseMatchesChain(forwarding, plan.Program.Forwarding) {
		return "", linuxroute.ErrScope
	}
	if plan.RetireMesh {
		observed, err := linuxroute.InspectRetiringMeshProgram(ctx, plan.Program, prerouting.Device, prerouting.Inode)
		return observed.Digest, err
	}
	observed, err := linuxroute.InspectEgressProgram(ctx, plan.Program, prerouting.Device, prerouting.Inode)
	if err != nil {
		return "", err
	}
	return observed.Digest, nil
}
