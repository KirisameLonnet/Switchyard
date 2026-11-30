package domain

import "time"

const RouteStageGuardChangeVersion = "switchyard.route-stage-guard-change.v1"

// RouteStageGuardChange authorizes one bounded change of the exact recorded
// activation's native guard. Its fence is independent of immutable receipts.
type RouteStageGuardChange struct {
	SchemaVersion  string             `json:"schemaVersion"`
	Target         RouteStageIdentity `json:"target"`
	ReceiptDigest  string             `json:"receiptSha256"`
	Fence          uint64             `json:"changeFence"`
	Action         string             `json:"action"`
	ConflictDigest string             `json:"conflictSha256,omitempty"`
	IssuedAt       string             `json:"issuedAt"`
	ExpiresAt      string             `json:"expiresAt"`
}

func (c RouteStageGuardChange) Valid() bool {
	issued, expires := routeStageTime(c.IssuedAt), routeStageTime(c.ExpiresAt)
	return c.SchemaVersion == RouteStageGuardChangeVersion && c.Target.Valid() &&
		c.Target.Stage == ActivateIngress && c.Target.Platform == "linux" && proofDigest(c.ReceiptDigest) && c.Fence > 0 &&
		(c.Action == "protect" && proofDigest(c.ConflictDigest) || c.Action == "resume" && c.ConflictDigest == "") &&
		!issued.IsZero() && expires.After(issued) && expires.Sub(issued) <= time.Minute
}

func (c RouteStageGuardChange) ValidAt(now time.Time) bool {
	return c.Valid() && !now.Before(routeStageTime(c.IssuedAt)) && now.Before(routeStageTime(c.ExpiresAt))
}

func (c RouteStageGuardChange) Matches(proof SignedRouteStageReceipt) bool {
	digest, err := proof.Digest()
	return err == nil && c.Target == proof.Receipt.Permit.Target && c.ReceiptDigest == digest
}
