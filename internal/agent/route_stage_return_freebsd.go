//go:build freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func PrepareOPNsenseRouteReturn(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformOPNsense) {
		return domain.SignedRouteStageReceipt{}, domain.ErrRouteStagePermit
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return domain.SignedRouteStageReceipt{}, err
	}
	return PrepareRouteReturn(ctx, opnsense.GatewayJournalDirectory, permit, key, authorize, observeOPNsenseRouteReturn)
}

func RefreshOPNsenseRouteReturn(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformOPNsense) {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return domain.SignedRouteStageObservation{}, err
	}
	return RefreshRouteReturn(ctx, opnsense.GatewayJournalDirectory, permit, key, authorize, observeOPNsenseRouteReturn)
}

func observeOPNsenseRouteReturn(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, error) {
	if artifact.OPNsense == nil {
		return "", opnsense.ErrReturnRoute
	}
	if p := artifact.OPNsense.Native.Policy; p != nil {
		if err := verifyPreparedPFPaths(ctx, artifact.OPNsense); err != nil {
			return "", err
		}
		return p.PathDigest, nil
	}
	if len(artifact.OPNsense.ReturnPaths) == 0 {
		return "", opnsense.ErrReturnRoute
	}
	rows := make([]domain.OPNsenseReturnRoute, 0, len(artifact.OPNsense.ReturnPaths))
	for _, path := range artifact.OPNsense.ReturnPaths {
		destination := path.Route.Destination
		if destination.Is6() && destination.IsLinkLocalUnicast() {
			destination = destination.WithZone(path.Route.Device)
		}
		observed, err := opnsense.ObserveReturnRoute(ctx, destination)
		if err != nil || observed != path.Route {
			return "", opnsense.ErrReturnRoute
		}
		rows = append(rows, observed)
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return "", opnsense.ErrReturnRoute
	}
	sum := sha256.Sum256(append([]byte("switchyard.opnsense-route-return-observation.v2\x00"), data...))
	return hex.EncodeToString(sum[:]), nil
}
