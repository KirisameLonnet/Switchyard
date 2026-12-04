//go:build linux || freebsd

package agent

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestInterruptedPFActivationJournalsOnlyAfterExactRestoredReadback(t *testing.T) {
	permit, prior, key := interruptedPFJournalFixture(t)
	directory := t.TempDir()
	readbackErr := errors.New("native rules differ from the checkpoint")
	for _, test := range []struct {
		name       string
		permit     domain.RouteStagePermit
		signingKey ed25519.PrivateKey
		readback   error
		wantRead   bool
	}{
		{name: "wrong key", permit: permit, signingKey: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))},
		{name: "live permit", permit: livePFRecoveryPermit(permit), signingKey: key},
		{name: "native drift", permit: permit, signingKey: key, readback: readbackErr, wantRead: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			journal, err := openNodeJournalRaw(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.close()
			called := false
			err = journal.saveInterruptedPFActivation(test.permit, prior, test.signingKey, func() error {
				called = true
				return test.readback
			})
			if err == nil || called != test.wantRead {
				t.Fatalf("interrupted recovery returned %v with readback=%t", err, called)
			}
		})
	}

	if _, found, err := PendingPFActivationFailure(directory, permit.Target.Scope, key); found || err != nil {
		t.Fatalf("an invalid recovery left a pending failure: %t %v", found, err)
	}
	journal, err := openNodeJournalRaw(directory)
	if err != nil {
		t.Fatal(err)
	}
	err = journal.saveInterruptedPFActivation(permit, prior, key, func() error { return nil })
	journal.close()
	if err != nil {
		t.Fatal(err)
	}
	proof, found, err := PendingPFActivationFailure(directory, permit.Target.Scope, key)
	if err != nil || !found || !proof.Receipt.Permit.Equal(permit) || proof.Receipt.FailureCode != domain.OPNsenseActivationInterrupted {
		t.Fatalf("the same expired attempt did not survive reopening the journal: %+v %v", proof.Receipt, err)
	}
	observedAt, _ := time.Parse(time.RFC3339Nano, proof.Receipt.ObservedAt)
	expiredAt, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
	if observedAt.Sub(expiredAt) <= domain.RouteStagePermitLifetime {
		t.Fatalf("the recovery must record the actual late readback: %s", observedAt)
	}
	priorFailure := proof.Receipt
	priorFailure.FailureCode = domain.OPNsenseActivationDeadline
	priorFailure.FailureSummary = domain.OPNsenseActivationFailureSummary(priorFailure.FailureCode)
	if _, err := domain.SignRouteStageReceipt(priorFailure, key); err == nil {
		t.Fatal("ordinary failure receipts must still respect their time bound")
	}
}

func livePFRecoveryPermit(permit domain.RouteStagePermit) domain.RouteStagePermit {
	now := time.Now().UTC()
	permit.IssuedAt = now.Add(-time.Second).Format(time.RFC3339Nano)
	permit.ExpiresAt = now.Add(time.Minute).Format(time.RFC3339Nano)
	return permit
}

func interruptedPFJournalFixture(t *testing.T) (domain.RouteStagePermit, domain.SignedRouteStageReceipt, ed25519.PrivateKey) {
	t.Helper()
	hash, local := strings.Repeat("a", 64), strings.Repeat("b", 64)
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node-" + local, NamespaceID: "root"}
	a := domain.RouteStageAssignment{Scope: scope, Platform: "opnsense", AuthorityID: "authority", Epoch: "epoch",
		AuthorityGeneration: 1, Fence: 1, ProjectedArtifactDigest: hash,
		Release: domain.RouteStageRelease{ResourceID: "mesh", WorkID: "work-" + hash, Revision: 1, InputGeneration: 1, PlanHash: hash, ArtifactDigest: hash}}
	issued := time.Now().UTC().Add(-time.Hour)
	priorPermit := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: a, AttemptFence: 1, OperationID: "prior-activate",
		Target:   domain.RouteStageIdentity{Scope: scope, Platform: a.Platform, Stage: domain.ActivateIngress, StepID: hash, ProgramDigest: hash},
		IssuedAt: issued.Format(time.RFC3339Nano), ExpiresAt: issued.Add(24 * time.Second).Format(time.RFC3339Nano)}
	key := ed25519.NewKeyFromSeed([]byte("interrupted-pf-test-seed-0000000"))
	prior, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion, Permit: priorPermit,
		ObservedAt: issued.Add(time.Second).Format(time.RFC3339Nano), ObservationDigest: hash, JournalDigest: hash}, key)
	if err != nil {
		t.Fatal(err)
	}
	permit := priorPermit
	a.Fence, a.ExpectedRevision = 2, 1
	a.PredecessorDigest, err = prior.Digest()
	if err != nil {
		t.Fatal(err)
	}
	a.PFContinuation = domain.PFRouteContinuation{InputGeneration: 2, PlanHash: local, RetainedMeshDigest: hash,
		LocalRelease: domain.RouteStageRelease{ResourceID: domain.EnrolledPolicyTargetResourceID(scope), WorkID: "work-" + local,
			Revision: 1, InputGeneration: 1, PlanHash: local, ArtifactDigest: local}}
	permit.Assignment, permit.OperationID = a, "interrupted-activate"
	permit.IssuedAt, permit.ExpiresAt = issued.Add(time.Minute).Format(time.RFC3339Nano), issued.Add(84*time.Second).Format(time.RFC3339Nano)
	return permit, prior, key
}
