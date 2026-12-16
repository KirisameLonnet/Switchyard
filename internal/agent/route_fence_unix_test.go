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
			if err := journal.writeRecord(routeAuthorityFenceFile, routeStageJournalLimit, routeAuthorityFence{routeAuthorityFenceVersion, base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), proof}); err != nil {
				t.Fatal(err)
			}
			journal.close()
			if j, err := openRouteNodeJournal(dir, next, key); j != nil || !errors.Is(err, ErrJournal) {
				t.Fatalf("rolled-back current pointer was treated as authority: %v", err)
			}
			if err := os.Remove(filepath.Join(dir, routeAuthorityFenceFile)); err != nil {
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
