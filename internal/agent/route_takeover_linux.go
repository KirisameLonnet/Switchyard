//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"

	"switchyard/internal/domain"
)

func (e RoutedExecutor) StageLinuxRouteTakeover(ctx context.Context, expected domain.RouteTakeoverChallenge, key ed25519.PrivateKey,
	read RouteTakeoverReader,
) (domain.SignedRouteTakeover, error) {
	var empty domain.SignedRouteTakeover
	authorize, err := takeoverObservationAuthority(expected, read, key, "linux")
	permit := expected.Source.Measurement.Challenge.Activation.Receipt.Permit
	if err != nil || ctx == nil || !e.acceptsLinuxActivation(permit, key) {
		return empty, domain.ErrNodeRecoveryProof
	}
	journal, err := openNodeJournalRaw(e.JournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	if err := checkRouteTakeoverTransition(journal, expected, key); err != nil {
		return empty, err
	}
	sample, err := e.refreshLinuxRouteActivationLocked(ctx, journal, permit, key, authorize)
	if err != nil {
		return empty, err
	}
	return persistRouteTakeover(ctx, journal, expected, sample, key, read)
}
