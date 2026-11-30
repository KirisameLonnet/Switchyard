package agent

import (
	"crypto/ed25519"
	"errors"
	"time"

	"switchyard/internal/domain"
)

// ObservedRouteStageConflict is the signed alternative to a positive native
// measurement. Other observation errors leave readiness to expire normally.
type ObservedRouteStageConflict struct {
	Proof domain.SignedRouteStageConflict
}

func (e *ObservedRouteStageConflict) Error() string { return e.Proof.Observation.Reason }

func signRouteStageConflict(receipt domain.SignedRouteStageReceipt, reason, nativeDigest string,
	at time.Time, key ed25519.PrivateKey,
) error {
	permit := receipt.Receipt.Permit
	digest, err := receipt.Digest()
	if err != nil {
		return errors.Join(domain.ErrRouteStageConflict, err)
	}
	event := domain.RouteStageConflict{SchemaVersion: domain.RouteStageConflictVersion,
		Target: permit.Target, OperationID: permit.OperationID, ReceiptDigest: digest,
		NativeDigest: nativeDigest, Reason: reason, ObservedAt: at.UTC().Format(time.RFC3339Nano)}
	if !event.Matches(receipt) {
		return domain.ErrRouteStageConflict
	}
	signed, err := domain.SignRouteStageConflict(event, key)
	if err != nil {
		return err
	}
	return &ObservedRouteStageConflict{Proof: signed}
}
