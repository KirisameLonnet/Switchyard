//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/domain"
)

func (e RoutedExecutor) InspectLinuxRouteRecovery(ctx context.Context, challenge domain.RouteRecoveryChallenge,
	projection []byte, key ed25519.PrivateKey, read RouteRecoveryReader,
) (domain.SignedRouteRecovery, error) {
	var empty domain.SignedRouteRecovery
	authorize, err := recoveryObservationAuthority(challenge, projection, read, key, "linux")
	permit := challenge.Activation.Receipt.Permit
	if err != nil || ctx == nil || !e.acceptsLinuxActivation(permit, key) {
		return empty, domain.ErrNodeRecoveryProof
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	sample, err := e.refreshLinuxRouteActivationLocked(ctx, journal, permit, key, authorize)
	if err != nil {
		return empty, err
	}
	return persistRouteRecovery(ctx, journal, challenge, sample, key, read)
}
