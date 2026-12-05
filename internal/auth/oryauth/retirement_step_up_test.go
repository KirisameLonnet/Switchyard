package oryauth

import (
	"testing"
	"time"
)

func TestRetirementStepUpProofIsBoundAndExpires(t *testing.T) {
	a := &Authenticator{cookieProofKey: [32]byte{1}}
	now := time.Unix(10_000, 0)
	expires := now.Add(retirementStepUpLifetime)
	session := SessionRef{ID: "session", IdentityID: "identity"}
	cookie := a.cookieProof("fixture cookie")
	proof := a.retirementProof("verified", "", session, cookie, expires)
	for _, row := range []struct {
		name, kind, flow string
		session          SessionRef
		cookie           CookieProof
		at               time.Time
		accepted         bool
	}{
		{"valid", "verified", "", session, cookie, now, true},
		{"session", "verified", "", SessionRef{ID: "other", IdentityID: session.IdentityID}, cookie, now, false},
		{"identity", "verified", "", SessionRef{ID: session.ID, IdentityID: "other"}, cookie, now, false},
		{"cookie", "verified", "", session, a.cookieProof("another cookie"), now, false},
		{"challenge", "flow", "flow-id", session, cookie, now, false},
		{"expired", "verified", "", session, cookie, expires, false},
		{"future", "verified", "", session, cookie, now.Add(-time.Second), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := a.validRetirementProof(row.kind, row.flow, row.session, row.cookie, proof, row.at); got != row.accepted {
				t.Fatalf("proof accepted = %t", got)
			}
		})
	}
}
