//go:build freebsd

package agent

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func StageOPNsenseRouteTakeover(ctx context.Context, management opnsense.ManagementPath, expected domain.RouteTakeoverChallenge,
	key ed25519.PrivateKey, read RouteTakeoverReader,
) (domain.SignedRouteTakeover, error) {
	var empty domain.SignedRouteTakeover
	authorize, err := takeoverObservationAuthority(expected, read, key, "opnsense")
	permit := expected.Source.Measurement.Challenge.Activation.Receipt.Permit
	if err != nil || ctx == nil || !validOPNsenseStageActivation(permit) {
		return empty, domain.ErrNodeRecoveryProof
	}
	journal, err := openNodeJournalRaw(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	if err := checkRouteTakeoverTransition(journal, expected, key); err != nil {
		return empty, err
	}
	sample, err := refreshOPNsenseRouteActivationLocked(ctx, journal, management, permit, key, authorize)
	if err != nil {
		return empty, err
	}
	return persistRouteTakeover(ctx, journal, expected, sample, key, read)
}
