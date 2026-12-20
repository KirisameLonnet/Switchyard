//go:build linux || freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func routeFenceFixture(t *testing.T, platform string, generation uint64) (ed25519.PrivateKey, domain.RouteTakeoverChallenge, []byte, domain.SignedRouteStageObservation) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	digest := strings.Repeat("a", 64)
	currentHead, nextHead := digest, strings.Repeat("b", 64)
	epoch, nextEpoch := "epoch-1", "epoch-2"
	if generation == 2 {
		currentHead, nextHead, epoch, nextEpoch = nextHead, strings.Repeat("c", 64), nextEpoch, "epoch-3"
	}
	projection := []byte("test-only projection: no native state is claimed")
	hash := sha256.Sum256(projection)
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "namespace"}
	signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	_, signerDigest, _ := domain.NodeRecoveryPublicKey(signer.PublicKey)
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: domain.RouteStageAssignment{
		Scope: scope, Platform: platform, AuthorityID: "authority", Epoch: epoch, AuthorityGeneration: generation, Fence: 1,
		Release:                 domain.RouteStageRelease{ResourceID: "policy", WorkID: "work-" + digest, Revision: 1, InputGeneration: 1, PlanHash: digest, ArtifactDigest: digest},
		ProjectedArtifactDigest: hex.EncodeToString(hash[:])},
		Target:       domain.RouteStageIdentity{Scope: scope, Platform: platform, StepID: digest, Stage: domain.ActivateIngress, ProgramDigest: digest},
		AttemptFence: 1, OperationID: "activation", IssuedAt: at.Format(time.RFC3339Nano), ExpiresAt: at.Add(time.Minute).Format(time.RFC3339Nano)}
	activation, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: p, ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}, key)
	if err != nil {
		t.Fatal(err)
	}
	sourceChallenge := domain.RouteRecoveryChallenge{Version: domain.RouteRecoveryChallengeVersion, AuthorityID: "authority", Epoch: epoch,
		Generation: generation, RecoveryID: "recovery", IntentRoot: "/intent", IntentClusterID: 42 + generation,
		HeadDigest: currentHead, CheckpointDigest: digest, Nonce: digest, SignerDigest: signerDigest, Activation: activation}
	source, err := domain.SignRouteRecovery(domain.RouteRecoveryMeasurement{Version: domain.RouteRecoveryMeasurementVersion, Challenge: sourceChallenge,
		ObservedAt: at.Add(time.Hour).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}, key)
	if err != nil {
		t.Fatal(err)
	}
	c := domain.RouteTakeoverChallenge{Version: domain.RouteTakeoverChallengeVersion, AuthorityID: "authority", PreviousHeadDigest: currentHead,
		PreviousGeneration: generation, NextEpoch: nextEpoch, NextGeneration: generation + 1, NextHeadDigest: nextHead, IntentRoot: "/intent",
		IntentClusterID: 43 + generation, PeerKeysDigest: digest, ReservationDigest: digest, StagedIntentDigest: digest, Nonce: digest, Source: source}
	receiptDigest, _ := activation.Digest()
	sample, err := domain.SignRouteStageObservation(domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion, Target: p.Target,
		OperationID: p.OperationID, ReceiptDigest: receiptDigest, ObservationDigest: digest, ObservedAt: at.Add(2 * time.Hour).Format(time.RFC3339Nano)}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, c, projection, sample
}

func TestRouteAuthorityFenceSurvivesReopenAndRejectsRetiredWriters(t *testing.T) {
	for _, platform := range []string{"linux", "opnsense"} {
		t.Run(platform, func(t *testing.T) {
			ctx := context.Background()
			key, c, projection, sample := routeFenceFixture(t, platform, 1)
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			journal, err := openNodeJournalRaw(dir)
			if err != nil {
				t.Fatal(err)
			}
			read := func(context.Context) (domain.RouteTakeoverChallenge, []byte, error) { return c, projection, nil }
			proof, err := persistRouteTakeover(ctx, journal, c, sample, key, read)
			if err != nil {
				t.Fatal(err)
			}
			journal.close()
			if j, err := openNodeJournal(dir); j != nil || !errors.Is(err, ErrRouteAuthorityFenced) {
				t.Fatalf("legacy journal writer was admitted: %v", err)
			}
			old := c.Source.Measurement.Challenge.Activation.Receipt.Permit.Assignment
			if j, err := openRouteNodeJournal(dir, old, key); j != nil || !errors.Is(err, ErrRouteAuthorityFenced) {
				t.Fatalf("retired route generation was admitted: %v", err)
			}
			next := old
			next.Epoch, next.AuthorityGeneration = c.NextEpoch, c.NextGeneration
			journal, err = openRouteNodeJournal(dir, next, key)
			if err != nil {
				t.Fatal(err)
			}
			next.Fence, next.ExpectedRevision, next.Release.Revision = old.Fence+1, old.Release.Revision, old.Release.Revision+1
			next.PredecessorDigest, _ = c.Source.Measurement.Challenge.Activation.Digest()
			next.TakeoverDigest, _ = proof.Digest()
			if verifyNativeStagePredecessor(journal, next, c.Source.Measurement.Challenge.Activation, key) != nil {
				t.Fatal("the native successor could not bind its durable handoff")
			}
			forged := next
			forged.TakeoverDigest = strings.Repeat("f", 64)
			if !errors.Is(checkRouteAuthorityFence(journal, forged, key), ErrRouteAuthorityFenced) ||
				verifyNativeStagePredecessor(journal, forged, c.Source.Measurement.Challenge.Activation, key) == nil {
				t.Fatal("a request digest bypassed the durable native handoff")
			}
			journal.close()
			foreign := next
			foreign.Scope.NamespaceID = "foreign"
			if j, err := openRouteNodeJournal(dir, foreign, key); j != nil || !errors.Is(err, ErrRouteAuthorityFenced) {
				t.Fatalf("another namespace inherited the fence: %v", err)
			}
			// Recreate the commit window after the current-file barrier but
			// before its history archive. Retry must recover the exact proof.
			if err := os.Remove(filepath.Join(dir, routeFenceHistoryFile(c))); err != nil {
				t.Fatal(err)
			}
			journal, err = openNodeJournalRaw(dir)
			if err != nil {
				t.Fatal(err)
			}
			replayed, err := persistRouteTakeover(ctx, journal, c, sample, key, read)
			if err != nil {
				t.Fatal(err)
			}
			original, _ := json.Marshal(proof)
			raw, _ := json.Marshal(replayed)
			if string(original) != string(raw) {
				t.Fatal("replay changed the durable takeover proof")
			}
			_, second, projected, observed := routeFenceFixture(t, platform, 2)
			if _, err := persistRouteTakeover(ctx, journal, second, observed, key, func(context.Context) (domain.RouteTakeoverChallenge, []byte, error) { return second, projected, nil }); err != nil {
				t.Fatal(err)
			}
			if err := checkRouteTakeoverTransition(journal, c, key); !errors.Is(err, ErrRouteAuthorityFenced) {
				t.Fatalf("a retired handoff rolled the fence back: %v", err)
			}
			// A rolled-back current file cannot hide its newer immutable history.
			fenceFile := routeFenceFileFor(c.AuthorityID)
			if err := journal.writeRecord(fenceFile, routeStageJournalLimit, routeAuthorityFence{routeAuthorityFenceVersion, base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), proof}); err != nil {
				t.Fatal(err)
			}
			journal.close()
			if j, err := openRouteNodeJournal(dir, next, key); j != nil || !errors.Is(err, ErrJournal) {
				t.Fatalf("rolled-back current pointer was treated as authority: %v", err)
			}
			if err := os.Remove(filepath.Join(dir, fenceFile)); err != nil {
				t.Fatal(err)
			}
			if j, err := openNodeJournal(dir); j != nil || !errors.Is(err, ErrJournal) {
				t.Fatalf("lost current pointer was treated as an unfenced namespace: %v", err)
			}
		})
	}
}

func TestRouteFenceUsesPerAuthorityRegistry(t *testing.T) {
	key, c, projection, sample := routeFenceFixture(t, "linux", 1)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := openNodeJournalRaw(dir)
	if err != nil {
		t.Fatal(err)
	}
	read := func(context.Context) (domain.RouteTakeoverChallenge, []byte, error) { return c, projection, nil }
	if _, err := persistRouteTakeover(context.Background(), journal, c, sample, key, read); err != nil {
		t.Fatal(err)
	}
	journal.close()
	registry, err := OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"authority", "peer"}, "authority")
	if err != nil {
		t.Fatal(err)
	}
	SetRouteAuthorityRegistry(registry)
	t.Cleanup(func() { SetRouteAuthorityRegistry(nil) })

	old := c.Source.Measurement.Challenge.Activation.Receipt.Permit.Assignment
	next := old
	next.Epoch, next.AuthorityGeneration = c.NextEpoch, c.NextGeneration
	open := func(a domain.RouteStageAssignment) error {
		j, err := openRouteNodeJournal(dir, a, key)
		if j != nil {
			j.close()
		}
		return err
	}
	if err := open(next); err != nil {
		t.Fatalf("active authority's current generation refused: %v", err)
	}
	foreign := next
	foreign.AuthorityID = "peer"
	if err := open(foreign); !errors.Is(err, ErrAuthorityNotActive) || !errors.Is(err, ErrRouteAuthorityFenced) {
		t.Fatalf("inactive peer admitted: %v", err)
	}
	// Handover to the peer: its own epoch chain is not covered by the
	// first authority's takeover fence, which stays in place.
	if err := registry.SetActive("peer"); err != nil {
		t.Fatal(err)
	}
	foreign.Epoch, foreign.AuthorityGeneration = "peer-epoch", 1
	if err := open(foreign); err != nil {
		t.Fatalf("trusted active peer refused: %v", err)
	}
	unknown := foreign
	unknown.AuthorityID = "stranger"
	if err := open(unknown); !errors.Is(err, ErrAuthorityUnknown) {
		t.Fatalf("unknown authority admitted: %v", err)
	}
	if err := open(next); !errors.Is(err, ErrAuthorityNotActive) {
		t.Fatalf("handed-over authority still admitted: %v", err)
	}
	// Failback: the first authority's retired generation stays refused, the
	// current one is accepted again.
	if err := registry.SetActive("authority"); err != nil {
		t.Fatal(err)
	}
	if err := open(old); !errors.Is(err, ErrRouteAuthorityFenced) {
		t.Fatalf("retired generation accepted after failback: %v", err)
	}
	if err := open(next); err != nil {
		t.Fatalf("current generation refused after failback: %v", err)
	}
}

func observedAfterIssue(p domain.RouteStagePermit) string {
	issued, _ := time.Parse(time.RFC3339Nano, p.IssuedAt)
	return issued.Add(time.Second).Format(time.RFC3339Nano)
}

// handoverFixture returns a node journal directory, the key, the first
// authority's installed activation receipt and a builder for assignments of
// either authority that continue the release lineage.
func handoverFixture(t *testing.T, platform string) (string, ed25519.PrivateKey, domain.SignedRouteStageReceipt, func(authority, epoch string, generation uint64, previous domain.SignedRouteStageReceipt) (domain.RouteStageAssignment, domain.RouteStagePermit)) {
	t.Helper()
	key, c, _, _ := routeFenceFixture(t, platform, 1)
	first := c.Source.Measurement.Challenge.Activation
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	build := func(authority, epoch string, generation uint64, previous domain.SignedRouteStageReceipt) (domain.RouteStageAssignment, domain.RouteStagePermit) {
		old := previous.Receipt.Permit
		a := old.Assignment
		a.AuthorityID, a.Epoch, a.AuthorityGeneration = authority, epoch, generation
		a.Fence, a.ExpectedRevision, a.Release.Revision = old.Assignment.Fence+1, old.Assignment.Release.Revision, old.Assignment.Release.Revision+1
		a.PredecessorDigest, _ = previous.Digest()
		p := old
		p.Assignment = a
		return a, p
	}
	return dir, key, first, build
}

func openAssignment(dir string, a domain.RouteStageAssignment, key ed25519.PrivateKey) error {
	j, err := openRouteNodeJournal(dir, a, key)
	if j != nil {
		j.close()
	}
	return err
}

func TestAuthorityHighWaterAdvancesOnlyAtCommit(t *testing.T) {
	dir, key, first, build := handoverFixture(t, "opnsense")
	registry, err := OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"authority", "peer"}, "authority")
	if err != nil {
		t.Fatal(err)
	}
	SetRouteAuthorityRegistry(registry)
	t.Cleanup(func() { SetRouteAuthorityRegistry(nil) })

	// A much higher generation passes admission but then fails a later
	// check (a failure receipt). The mark must not move.
	higher, permit := build("authority", "epoch-9", 9, first)
	if err := openAssignment(dir, higher, key); err != nil {
		t.Fatalf("higher generation refused at admission: %v", err)
	}
	if _, err := signRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit,
		ObservedAt: observedAfterIssue(permit), FailureCode: domain.OPNsenseActivationCheckpoint, FailureSummary: domain.OPNsenseActivationFailureSummary(domain.OPNsenseActivationCheckpoint)}, key); err != nil {
		t.Fatal(err)
	}
	if _, generation, ok := registry.Mark("authority"); ok {
		t.Fatalf("admission or a failure receipt raised the mark to %d", generation)
	}
	// The authority's real next generation is therefore still acceptable.
	next, _ := build("authority", "epoch-2", 2, first)
	if err := openAssignment(dir, next, key); err != nil {
		t.Fatalf("valid artifact locked out by an earlier failed one: %v", err)
	}
	// A successful receipt is the commit point.
	if _, err := signRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit,
		ObservedAt: observedAfterIssue(permit), ObservationDigest: strings.Repeat("a", 64), JournalDigest: strings.Repeat("a", 64)}, key); err != nil {
		t.Fatal(err)
	}
	if _, generation, ok := registry.Mark("authority"); !ok || generation != 9 {
		t.Fatalf("commit did not record the position: %d %t", generation, ok)
	}
	if err := openAssignment(dir, next, key); !errors.Is(err, ErrAuthorityRollback) {
		t.Fatalf("older generation accepted after commit: %v", err)
	}
}

func TestRouteStageHandoverAndFailbackBetweenAuthorities(t *testing.T) {
	dir, key, first, build := handoverFixture(t, "linux")
	signer := domain.NodeRecoverySigner{Scope: first.Receipt.Permit.Target.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	registry, err := OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"authority", "peer"}, "authority")
	if err != nil {
		t.Fatal(err)
	}
	SetRouteAuthorityRegistry(registry)
	t.Cleanup(func() { SetRouteAuthorityRegistry(nil) })
	commit := func(permit domain.RouteStagePermit) domain.SignedRouteStageReceipt {
		t.Helper()
		receipt, err := signRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit,
			ObservedAt: observedAfterIssue(permit), ObservationDigest: strings.Repeat("a", 64), JournalDigest: strings.Repeat("a", 64)}, key)
		if err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	verify := func(a domain.RouteStageAssignment, previous domain.SignedRouteStageReceipt) error {
		j, err := openNodeJournalRaw(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer j.close()
		return verifyNativeStagePredecessor(j, a, previous, key)
	}

	// A installs its first artifact.
	a1 := first.Receipt.Permit
	if err := openAssignment(dir, a1.Assignment, key); err != nil {
		t.Fatal(err)
	}
	aReceipt := commit(a1)

	// Handover: the connected control plane is now B. A's artifacts stop being
	// accepted; B's first artifact replaces A's installed one.
	if err := registry.SetActive("peer"); err != nil {
		t.Fatal(err)
	}
	aStale, _ := build("authority", "epoch-1", 2, aReceipt)
	if err := openAssignment(dir, aStale, key); !errors.Is(err, ErrAuthorityNotActive) {
		t.Fatalf("A accepted while B is active: %v", err)
	}
	b1, b1Permit := build("peer", "peer-e1", 1, aReceipt)
	if err := openAssignment(dir, b1, key); err != nil {
		t.Fatalf("B's first artifact refused: %v", err)
	}
	if err := verify(b1, aReceipt); err != nil {
		t.Fatalf("handover over A's installed receipt refused: %v", err)
	}
	// Without the handover rule, plain continuation is still strict.
	if aReceipt.Receipt.Permit.Assignment.VerifyPredecessor(aReceipt, signer) == nil {
		t.Fatal("self-continuation across epochs unexpectedly passed")
	}
	bReceipt := commit(b1Permit)
	// The handover still validates the artifact itself: a broken lineage fails.
	broken := b1
	broken.ExpectedRevision++
	if err := verify(broken, aReceipt); err == nil {
		t.Fatal("handover skipped lineage validation")
	}

	// Failback: A is the connected control plane again. A's new artifact
	// replaces B's; A's old and B's old artifacts are refused.
	if err := registry.SetActive("authority"); err != nil {
		t.Fatal(err)
	}
	a2, a2Permit := build("authority", "epoch-2", 2, bReceipt)
	if err := openAssignment(dir, a2, key); err != nil {
		t.Fatalf("A's new artifact refused after failback: %v", err)
	}
	if err := verify(a2, bReceipt); err != nil {
		t.Fatalf("A's takeover back over B refused: %v", err)
	}
	commit(a2Permit)
	if err := openAssignment(dir, a1.Assignment, key); !errors.Is(err, ErrAuthorityRollback) {
		t.Fatalf("A's old artifact accepted after failback: %v", err)
	}
	if err := openAssignment(dir, b1, key); !errors.Is(err, ErrAuthorityNotActive) {
		t.Fatalf("B's old artifact accepted after failback: %v", err)
	}
}

func routeFenceFixtureForAuthority(t *testing.T, platform, authorityID string, generation uint64) (ed25519.PrivateKey, domain.RouteTakeoverChallenge, []byte, domain.SignedRouteStageObservation) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	digest := strings.Repeat("a", 64)
	currentHead, nextHead := digest, strings.Repeat("b", 64)
	epoch, nextEpoch := authorityID+"-epoch-1", authorityID+"-epoch-2"
	if generation == 2 {
		currentHead, nextHead, epoch, nextEpoch = nextHead, strings.Repeat("c", 64), nextEpoch, authorityID+"-epoch-3"
	}
	projection := []byte("test-only projection: no native state is claimed")
	hash := sha256.Sum256(projection)
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "namespace"}
	signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	_, signerDigest, _ := domain.NodeRecoveryPublicKey(signer.PublicKey)
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: domain.RouteStageAssignment{
		Scope: scope, Platform: platform, AuthorityID: authorityID, Epoch: epoch, AuthorityGeneration: generation, Fence: 1,
		Release:                 domain.RouteStageRelease{ResourceID: "policy", WorkID: "work-" + digest, Revision: 1, InputGeneration: 1, PlanHash: digest, ArtifactDigest: digest},
		ProjectedArtifactDigest: hex.EncodeToString(hash[:])},
		Target:       domain.RouteStageIdentity{Scope: scope, Platform: platform, StepID: digest, Stage: domain.ActivateIngress, ProgramDigest: digest},
		AttemptFence: 1, OperationID: "activation", IssuedAt: at.Format(time.RFC3339Nano), ExpiresAt: at.Add(time.Minute).Format(time.RFC3339Nano)}
	activation, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: p, ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}, key)
	if err != nil {
		t.Fatal(err)
	}
	sourceChallenge := domain.RouteRecoveryChallenge{Version: domain.RouteRecoveryChallengeVersion, AuthorityID: authorityID, Epoch: epoch,
		Generation: generation, RecoveryID: "recovery", IntentRoot: "/intent", IntentClusterID: 42 + generation,
		HeadDigest: currentHead, CheckpointDigest: digest, Nonce: digest, SignerDigest: signerDigest, Activation: activation}
	source, err := domain.SignRouteRecovery(domain.RouteRecoveryMeasurement{Version: domain.RouteRecoveryMeasurementVersion, Challenge: sourceChallenge,
		ObservedAt: at.Add(time.Hour).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}, key)
	if err != nil {
		t.Fatal(err)
	}
	c := domain.RouteTakeoverChallenge{Version: domain.RouteTakeoverChallengeVersion, AuthorityID: authorityID, PreviousHeadDigest: currentHead,
		PreviousGeneration: generation, NextEpoch: nextEpoch, NextGeneration: generation + 1, NextHeadDigest: nextHead, IntentRoot: "/intent",
		IntentClusterID: 43 + generation, PeerKeysDigest: digest, ReservationDigest: digest, StagedIntentDigest: digest, Nonce: digest, Source: source}
	receiptDigest, _ := activation.Digest()
	sample, err := domain.SignRouteStageObservation(domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion, Target: p.Target,
		OperationID: p.OperationID, ReceiptDigest: receiptDigest, ObservationDigest: digest, ObservedAt: at.Add(2 * time.Hour).Format(time.RFC3339Nano)}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, c, projection, sample
}

func TestRouteTakeoverJournalPartitionedByAuthority(t *testing.T) {
	key, challengeA, projA, sampleA := routeFenceFixtureForAuthority(t, "linux", "auth-a", 1)
	_, challengeB, projB, sampleB := routeFenceFixtureForAuthority(t, "linux", "auth-b", 1)
	_, challengeA2, projA2, sampleA2 := routeFenceFixtureForAuthority(t, "linux", "auth-a", 2)
	_, stranger, projS, sampleS := routeFenceFixtureForAuthority(t, "linux", "stranger", 1)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	registry, err := OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"auth-a", "auth-b"}, "auth-a")
	if err != nil {
		t.Fatal(err)
	}
	SetRouteAuthorityRegistry(registry)
	t.Cleanup(func() { SetRouteAuthorityRegistry(nil) })

	if routeFenceFileFor("auth-a") == routeFenceFileFor("auth-b") {
		t.Fatal("distinct authorities shared a takeover fence filename")
	}

	journal, err := openNodeJournalRaw(dir)
	if err != nil {
		t.Fatal(err)
	}
	proofA, err := persistRouteTakeover(context.Background(), journal, challengeA, sampleA, key,
		func(context.Context) (domain.RouteTakeoverChallenge, []byte, error) { return challengeA, projA, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.SetActive("auth-b"); err != nil {
		t.Fatal(err)
	}
	proofB, err := persistRouteTakeover(context.Background(), journal, challengeB, sampleB, key,
		func(context.Context) (domain.RouteTakeoverChallenge, []byte, error) { return challengeB, projB, nil })
	if err != nil {
		t.Fatalf("peer takeover failed against A's partition: %v", err)
	}
	if _, err := persistRouteTakeover(context.Background(), journal, stranger, sampleS, key,
		func(context.Context) (domain.RouteTakeoverChallenge, []byte, error) { return stranger, projS, nil }); err == nil {
		t.Fatal("untrusted authority wrote a takeover partition")
	}

	// Verify both partitions coexist and never cross-bind.
	digestA, _ := proofA.Digest()
	digestB, _ := proofB.Digest()
	assignB := challengeB.Source.Measurement.Challenge.Activation.Receipt.Permit.Assignment
	assignB.Epoch, assignB.AuthorityGeneration, assignB.TakeoverDigest = challengeB.NextEpoch, challengeB.NextGeneration, digestB
	gotB, err := nativeStageTakeover(journal, assignB, key)
	if err != nil || gotB == nil {
		t.Fatalf("B could not read its own partition proof: %v", err)
	}
	cross := assignB
	cross.TakeoverDigest = digestA
	if _, err := nativeStageTakeover(journal, cross, key); !errors.Is(err, ErrRouteAuthorityFenced) {
		t.Fatalf("B accepted A's takeover digest: %v", err)
	}

	// Advancing A leaves B's partition completely untouched.
	if err := registry.SetActive("auth-a"); err != nil {
		t.Fatal(err)
	}
	proofA2, err := persistRouteTakeover(context.Background(), journal, challengeA2, sampleA2, key,
		func(context.Context) (domain.RouteTakeoverChallenge, []byte, error) { return challengeA2, projA2, nil })
	if err != nil {
		t.Fatalf("A could not advance its own partition after B wrote: %v", err)
	}
	digestA2, _ := proofA2.Digest()
	assignA := challengeA2.Source.Measurement.Challenge.Activation.Receipt.Permit.Assignment
	assignA.Epoch, assignA.AuthorityGeneration, assignA.TakeoverDigest = challengeA2.NextEpoch, challengeA2.NextGeneration, digestA2
	if _, err := nativeStageTakeover(journal, assignA, key); err != nil {
		t.Fatalf("A could not read its advanced partition: %v", err)
	}
	if err := checkRouteTakeoverTransition(journal, challengeA, key); !errors.Is(err, ErrRouteAuthorityFenced) {
		t.Fatalf("A rolled back its partition: %v", err)
	}
	if err := registry.SetActive("auth-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := nativeStageTakeover(journal, assignB, key); err != nil {
		t.Fatalf("advancing A disturbed B's partition: %v", err)
	}

	// Rollback of A's partition fails closed even while B is valid.
	pub := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if err := journal.writeRecord(routeFenceFileFor("auth-a"), routeStageJournalLimit, routeAuthorityFence{routeAuthorityFenceVersion, pub, proofA}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readRouteAuthorityFenceFor(journal, "auth-a", key); !errors.Is(err, ErrJournal) {
		t.Fatalf("rolled-back partition was accepted: %v", err)
	}
	// Restore valid A2 before testing partition swap.
	if err := journal.writeRecord(routeFenceFileFor("auth-a"), routeStageJournalLimit, routeAuthorityFence{routeAuthorityFenceVersion, pub, proofA2}); err != nil {
		t.Fatal(err)
	}
	// Swapping A's fence into B's partition filename must fail closed.
	if err := journal.writeRecord(routeFenceFileFor("auth-b"), routeStageJournalLimit, routeAuthorityFence{routeAuthorityFenceVersion, pub, proofA2}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readRouteAuthorityFence(journal, key); !errors.Is(err, ErrJournal) {
		t.Fatalf("swapped partition record was accepted: %v", err)
	}
	// Deleting B's partition fence while its history exists fails closed.
	if err := os.Remove(filepath.Join(dir, routeFenceFileFor("auth-b"))); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readRouteAuthorityFenceFor(journal, "auth-a", key); !errors.Is(err, ErrJournal) {
		t.Fatalf("missing partition pointer with history was ignored: %v", err)
	}
	journal.close()
	if j, err := openNodeJournal(dir); j != nil || !errors.Is(err, ErrJournal) {
		t.Fatalf("legacy journal ignored corrupt partition: %v", err)
	}
}

func TestLegacyRouteFenceUpgradeToPartitionedLayout(t *testing.T) {
	key, c1, proj1, sample1 := routeFenceFixtureForAuthority(t, "linux", "authority", 1)
	_, c2, proj2, sample2 := routeFenceFixtureForAuthority(t, "linux", "authority", 2)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	source := c1.Source.Measurement.Challenge.Activation
	proof1, err := domain.SignRouteTakeover(domain.RouteTakeoverMeasurement{Version: domain.RouteTakeoverMeasurementVersion, Challenge: c1,
		ObservedAt: sample1.Observation.ObservedAt, ObservationDigest: sample1.Observation.ObservationDigest, JournalDigest: c1.Source.Measurement.JournalDigest}, key)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := openNodeJournalRaw(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.close()
	if err := journal.writeRecord(routeAuthorityFenceFile, routeStageJournalLimit, routeAuthorityFence{routeAuthorityFenceVersion, pub, proof1}); err != nil {
		t.Fatal(err)
	}
	if err := writeStageArchive(journal, routeFenceHistoryFileFor("", c1), proof1); err != nil {
		t.Fatal(err)
	}
	// Legacy record is recognized and enforces anti-rollback.
	a1 := source.Receipt.Permit.Assignment
	if err := checkRouteAuthorityFence(journal, a1, key); !errors.Is(err, ErrRouteAuthorityFenced) {
		t.Fatalf("legacy fence admitted retired generation: %v", err)
	}
	// Upgrade to generation 2 writes to authority's partition without deleting legacy.
	proof2, err := persistRouteTakeover(context.Background(), journal, c2, sample2, key,
		func(context.Context) (domain.RouteTakeoverChallenge, []byte, error) { return c2, proj2, nil })
	if err != nil {
		t.Fatalf("upgrade from legacy fence to partitioned fence failed: %v", err)
	}
	got, found, fromLegacy, err := readRouteAuthorityFenceFor(journal, "authority", key)
	if err != nil || !found || fromLegacy || got.Proof.Measurement.Challenge.NextGeneration != proof2.Measurement.Challenge.NextGeneration {
		t.Fatalf("expected partitioned generation 2 after upgrade: found=%t legacy=%t err=%v", found, fromLegacy, err)
	}
	// Partition cannot be rolled back below legacy generation.
	if err := journal.writeRecord(routeFenceFileFor("authority"), routeStageJournalLimit, routeAuthorityFence{routeAuthorityFenceVersion, pub, proof1}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readRouteAuthorityFenceFor(journal, "authority", key); !errors.Is(err, ErrJournal) {
		t.Fatalf("partition rolled back below legacy fence was accepted: %v", err)
	}
	_ = proj1
}
