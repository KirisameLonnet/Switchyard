package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestRouteRecoveryBindsHistoricalActivationAndExactSealedRound(t *testing.T) {
	for _, platform := range []string{"linux", "opnsense"} {
		t.Run(platform, func(t *testing.T) {
			key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
			digest := strings.Repeat("a", 64)
			scope := NodeRecoveryScope{"tenant", "node", "namespace"}
			signer := NodeRecoverySigner{scope, base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
			_, signerDigest, _ := NodeRecoveryPublicKey(signer.PublicKey)
			at := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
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
			challenge := RouteRecoveryChallenge{RouteRecoveryChallengeVersion, "authority", "epoch-1", 1,
				"recovery", "/intent", 42, digest, digest, digest, signerDigest, activation}
			measurement := RouteRecoveryMeasurement{RouteRecoveryMeasurementVersion, challenge,
				at.Add(24 * time.Hour).Format(time.RFC3339Nano), digest, digest}
			proof, err := SignRouteRecovery(measurement, key)
			if err != nil || proof.Verify(challenge, signer) != nil {
				t.Fatal("an expired installation permit must still support exact historical recovery", err)
			}
			for _, field := range []string{"authority", "epoch", "generation", "round", "root", "cluster", "head", "checkpoint", "nonce", "signer", "preparation", "observation", "journal", "old-time", "signature"} {
				t.Run(field, func(t *testing.T) {
					changed := proof
					c := &changed.Measurement.Challenge
					switch field {
					case "authority":
						c.AuthorityID = "other"
					case "epoch":
						c.Epoch = "epoch-2"
					case "generation":
						c.Generation++
					case "round":
						c.RecoveryID = "other"
					case "root":
						c.IntentRoot = "/other"
					case "cluster":
						c.IntentClusterID++
					case "head":
						c.HeadDigest = strings.Repeat("b", 64)
					case "checkpoint":
						c.CheckpointDigest = strings.Repeat("b", 64)
					case "nonce":
						c.Nonce = strings.Repeat("b", 64)
					case "signer":
						c.SignerDigest = strings.Repeat("b", 64)
					case "preparation":
						c.Activation.Receipt.Permit.Target.Stage = PrepareReturn
					case "observation":
						changed.Measurement.ObservationDigest = strings.Repeat("b", 64)
					case "journal":
						changed.Measurement.JournalDigest = strings.Repeat("b", 64)
					case "old-time":
						changed.Measurement.ObservedAt = activation.Receipt.ObservedAt
					case "signature":
						changed.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
					}
					if changed.Verify(challenge, signer) == nil {
						t.Fatal("modified recovery proof passed")
					}
				})
			}
			foreign := signer
			foreign.Scope.NamespaceID = "other"
			if proof.Verify(challenge, foreign) == nil {
				t.Fatal("a foreign namespace verified the recovery proof")
			}
		})
	}
}
