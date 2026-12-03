package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func routeTakeoverTestFixture(t *testing.T, platform string) (ed25519.PrivateKey, NodeRecoverySigner, RouteTakeoverMeasurement) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	digest := strings.Repeat("a", 64)
	scope := NodeRecoveryScope{"tenant", "node", "namespace"}
	signer := NodeRecoverySigner{scope, base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	_, signerDigest, _ := NodeRecoveryPublicKey(signer.PublicKey)
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	permit := RouteStagePermit{SchemaVersion: RouteStagePermitVersion, Assignment: RouteStageAssignment{
		Scope: scope, Platform: platform, AuthorityID: "authority", Epoch: "epoch-1", AuthorityGeneration: 1, Fence: 1,
		Release: RouteStageRelease{"policy", "work-" + digest, 1, 1, digest, digest}, ProjectedArtifactDigest: digest},
		Target: RouteStageIdentity{scope, platform, digest, ActivateIngress, digest}, AttemptFence: 2, OperationID: "activation",
		IssuedAt: at.Format(time.RFC3339Nano), ExpiresAt: at.Add(time.Minute).Format(time.RFC3339Nano)}
	activation, err := SignRouteStageReceipt(RouteStageReceipt{SchemaVersion: RouteStageReceiptVersion, Permit: permit,
		ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano), ObservationDigest: digest, JournalDigest: digest}, key)
	if err != nil {
		t.Fatal(err)
	}
	sourceChallenge := RouteRecoveryChallenge{RouteRecoveryChallengeVersion, "authority", "epoch-1", 1,
		"recovery", "/intent", 42, digest, digest, digest, signerDigest, activation}
	source, err := SignRouteRecovery(RouteRecoveryMeasurement{RouteRecoveryMeasurementVersion, sourceChallenge,
		at.Add(time.Hour).Format(time.RFC3339Nano), digest, digest}, key)
	if err != nil {
		t.Fatal(err)
	}
	challenge := RouteTakeoverChallenge{Version: RouteTakeoverChallengeVersion, AuthorityID: "authority", PreviousHeadDigest: digest,
		PreviousGeneration: 1, NextEpoch: "epoch-2", NextGeneration: 2, NextHeadDigest: strings.Repeat("b", 64), IntentRoot: "/intent",
		IntentClusterID: 18446744073709551614, PeerKeysDigest: digest, ReservationDigest: digest, StagedIntentDigest: digest, Nonce: digest, Source: source}
	return key, signer, RouteTakeoverMeasurement{RouteTakeoverMeasurementVersion, challenge, at.Add(2 * time.Hour).Format(time.RFC3339Nano), digest, digest}
}

func TestRouteTakeoverRequiresExactSuccessorAndNativeSource(t *testing.T) {
	for _, platform := range []string{"linux", "opnsense"} {
		t.Run(platform, func(t *testing.T) {
			key, signer, measurement := routeTakeoverTestFixture(t, platform)
			proof, err := SignRouteTakeover(measurement, key)
			if err != nil || proof.Verify(measurement.Challenge, signer) != nil {
				t.Fatal("exact successor could not acknowledge an expired installed source", err)
			}
			for _, field := range []string{"authority", "old-head", "old-generation", "old-epoch", "next-generation", "next-head", "root", "cluster", "peer-keys", "reservation", "staged-data", "nonce", "source", "observation", "journal", "time", "signature"} {
				t.Run(field, func(t *testing.T) {
					changed := proof
					c := &changed.Measurement.Challenge
					switch field {
					case "authority":
						c.AuthorityID = "other"
					case "old-head":
						c.PreviousHeadDigest = strings.Repeat("b", 64)
					case "old-generation":
						c.PreviousGeneration++
					case "old-epoch":
						c.NextEpoch = "epoch-1"
					case "next-generation":
						c.NextGeneration++
					case "next-head":
						c.NextHeadDigest = strings.Repeat("c", 64)
					case "root":
						c.IntentRoot = "/foreign"
					case "cluster":
						c.IntentClusterID--
					case "peer-keys":
						c.PeerKeysDigest = strings.Repeat("b", 64)
					case "reservation":
						c.ReservationDigest = strings.Repeat("b", 64)
					case "staged-data":
						c.StagedIntentDigest = strings.Repeat("b", 64)
					case "nonce":
						c.Nonce = strings.Repeat("b", 64)
					case "source":
						c.Source.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
					case "observation":
						changed.Measurement.ObservationDigest = strings.Repeat("b", 64)
					case "journal":
						changed.Measurement.JournalDigest = strings.Repeat("b", 64)
					case "time":
						changed.Measurement.ObservedAt = measurement.Challenge.Source.Measurement.ObservedAt
					case "signature":
						changed.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
					}
					if changed.Verify(measurement.Challenge, signer) == nil {
						t.Fatal("modified takeover proof was accepted")
					}
				})
			}
			wrong := measurement
			wrong.Challenge.IntentClusterID = wrong.Challenge.Source.Measurement.Challenge.IntentClusterID
			if _, err := SignRouteTakeover(wrong, key); err == nil {
				t.Fatal("the source cluster cannot stand in for a successor")
			}
		})
	}
}

func TestRouteTakeoverPredecessorOnlyBridgesItsExactHandoff(t *testing.T) {
	for _, platform := range []string{"linux", "opnsense"} {
		t.Run(platform, func(t *testing.T) {
			key, signer, measurement := routeTakeoverTestFixture(t, platform)
			takeover, err := SignRouteTakeover(measurement, key)
			if err != nil {
				t.Fatal(err)
			}
			previous := measurement.Challenge.Source.Measurement.Challenge.Activation
			a := previous.Receipt.Permit.Assignment
			a.Epoch, a.AuthorityGeneration = measurement.Challenge.NextEpoch, measurement.Challenge.NextGeneration
			a.Fence, a.ExpectedRevision, a.Release.Revision = 4, 1, 3
			a.Release.WorkID = "work-" + strings.Repeat("c", 64)
			a.PredecessorDigest, _ = previous.Digest()
			a.TakeoverDigest, _ = takeover.Digest()
			if a.VerifyTakeoverPredecessor(previous, takeover, signer) != nil || a.VerifyPredecessor(previous, signer) == nil {
				t.Fatal("the handoff must explicitly bridge the exact previous activation")
			}
			for _, field := range []string{"takeover", "predecessor", "epoch", "generation", "namespace", "platform", "revision", "fence"} {
				changed := a
				switch field {
				case "takeover":
					changed.TakeoverDigest = strings.Repeat("f", 64)
				case "predecessor":
					changed.PredecessorDigest = strings.Repeat("f", 64)
				case "epoch":
					changed.Epoch = "another-successor"
				case "generation":
					changed.AuthorityGeneration++
				case "namespace":
					changed.Scope.NamespaceID = "other"
				case "platform":
					changed.Platform = "other"
				case "revision":
					changed.ExpectedRevision++
				case "fence":
					changed.Fence = 1
				}
				if changed.VerifyTakeoverPredecessor(previous, takeover, signer) == nil {
					t.Fatalf("%s escaped the signed handoff", field)
				}
			}
			forged := takeover
			forged.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			a.TakeoverDigest, _ = forged.Digest()
			if a.VerifyTakeoverPredecessor(previous, forged, signer) == nil {
				t.Fatal("a matching digest substituted for the node signature")
			}
		})
	}
}
