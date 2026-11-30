//go:build freebsd

package agent

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func InspectOPNsenseRouteRecovery(ctx context.Context, management opnsense.ManagementPath, challenge domain.RouteRecoveryChallenge,
	projection []byte, key ed25519.PrivateKey, read RouteRecoveryReader,
) (domain.SignedRouteRecovery, error) {
	var empty domain.SignedRouteRecovery
	authorize, err := recoveryObservationAuthority(challenge, projection, read, key, "opnsense")
	permit := challenge.Activation.Receipt.Permit
	if err != nil || ctx == nil || !validOPNsenseStageActivation(permit) {
		return empty, domain.ErrNodeRecoveryProof
	}
	journal, err := openRouteNodeJournal(opnsense.GatewayJournalDirectory, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	sample, err := refreshOPNsenseRouteActivationLocked(ctx, journal, management, permit, key, authorize)
	if err != nil {
		return empty, err
	}
	return persistRouteRecovery(ctx, journal, challenge, sample, key, read)
}
