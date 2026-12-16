//go:build linux || freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

var ErrRouteAuthorityFenced = errors.New("native route namespace has been fenced to another authority generation")

const routeAuthorityFenceFile = "route-authority-fence.json"
const routeAuthorityFenceVersion = "switchyard.route-authority-fence.v1"

type routeAuthorityFence struct {
	Version         string                     `json:"schemaVersion"`
	SignerPublicKey string                     `json:"signerPublicKey"`
	Proof           domain.SignedRouteTakeover `json:"proof"`
}

func readRouteAuthorityFence(journal *nodeJournal, key ed25519.PrivateKey) (routeAuthorityFence, bool, error) {
	var fence, empty routeAuthorityFence
	found, err := journal.readRecord(routeAuthorityFenceFile, routeStageJournalLimit, &fence)
	if err != nil {
		return empty, found, err
	}
	generation, digest, err := latestRouteFenceHistory(journal)
	if err != nil || !found && generation != 0 {
		return empty, false, ErrJournal
	}
	if !found {
		return empty, false, nil
	}
	c := fence.Proof.Measurement.Challenge
	signer := domain.NodeRecoverySigner{Scope: c.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope, PublicKey: fence.SignerPublicKey}
	if generation > c.NextGeneration || generation == c.NextGeneration && digest != c.NextHeadDigest ||
		fence.Version != routeAuthorityFenceVersion || fence.Proof.Verify(c, signer) != nil || len(key) != 0 &&
		(len(key) != ed25519.PrivateKeySize || fence.SignerPublicKey != base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))) {
		return empty, false, ErrJournal
	}
	return fence, true, nil
}

func routeFenceHistoryFile(c domain.RouteTakeoverChallenge) string {
	return "route-authority-history-" + strconv.FormatUint(c.NextGeneration, 10) + "-" + c.NextHeadDigest + ".json"
}

// The immutable history detects a missing or rolled-back current pointer.
// A crash after the current-file barrier but before archiving is recoverable;
// a pointer older than durable history is explicitly unknown.
func latestRouteFenceHistory(journal *nodeJournal) (uint64, string, error) {
	fd, err := unix.Openat(journal.dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, "", ErrJournal
	}
	directory := os.NewFile(uintptr(fd), "route-authority-history")
	defer directory.Close()
	var latest uint64
	var digest string
	for {
		names, err := directory.Readdirnames(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, "", ErrJournal
		}
		for _, name := range names {
			stem, matched := strings.CutPrefix(name, "route-authority-history-")
			if !matched {
				continue
			}
			stem, matched = strings.CutSuffix(stem, ".json")
			number, hash, split := strings.Cut(stem, "-")
			generation, parseErr := strconv.ParseUint(number, 10, 64)
			if !matched || !split || parseErr != nil || generation == 0 || strconv.FormatUint(generation, 10) != number || !validJournalDigest(hash) ||
				generation == latest && hash != digest {
				return 0, "", ErrJournal
			}
			if generation > latest {
				latest, digest = generation, hash
			}
		}
		if errors.Is(err, io.EOF) {
			return latest, digest, nil
		}
	}
}

func routeFenceAdmits(fence routeAuthorityFence, scope domain.NodeRecoveryScope, platform, authority, epoch string, generation uint64) bool {
	c := fence.Proof.Measurement.Challenge
	source := c.Source.Measurement.Challenge.Activation.Receipt.Permit.Target
	return source.Scope == scope && source.Platform == platform && (authority == "" || c.AuthorityID == authority) && c.NextEpoch == epoch && c.NextGeneration == generation
}

var routeAuthorityRegistry atomic.Pointer[AuthorityRegistry]

// SetRouteAuthorityRegistry installs the per-authority trust and anti-rollback
// state of a two-site node. With none installed the node keeps the single
// authority behaviour of the fence alone.
func SetRouteAuthorityRegistry(r *AuthorityRegistry) { routeAuthorityRegistry.Store(r) }

func checkRouteAuthorityFence(journal *nodeJournal, a domain.RouteStageAssignment, key ed25519.PrivateKey) error {
	registry := routeAuthorityRegistry.Load()
	if registry != nil {
		if err := registry.Check(a.AuthorityID, a.Epoch, a.AuthorityGeneration); err != nil {
			return errors.Join(ErrRouteAuthorityFenced, err)
		}
	}
	fence, found, err := readRouteAuthorityFence(journal, key)
	if err != nil {
		return err
	}
	// A takeover fence belongs to one authority's epoch chain. Another trusted
	// authority has its own chain and its own registry mark.
	if registry != nil && found && fence.Proof.Measurement.Challenge.AuthorityID != a.AuthorityID {
		found = false
	}
	if found && !routeFenceAdmits(fence, a.Scope, a.Platform, a.AuthorityID, a.Epoch, a.AuthorityGeneration) {
		return ErrRouteAuthorityFenced
	}
	if a.TakeoverDigest != "" {
		digest, digestErr := fence.Proof.Digest()
		if !found || digestErr != nil || digest != a.TakeoverDigest {
			return ErrRouteAuthorityFenced
		}
	}
	return nil
}

func nativeStageTakeover(journal *nodeJournal, a domain.RouteStageAssignment, key ed25519.PrivateKey) (*domain.SignedRouteTakeover, error) {
	if a.TakeoverDigest == "" {
		return nil, nil
	}
	if err := checkRouteAuthorityFence(journal, a, key); err != nil {
		return nil, err
	}
	fence, found, err := readRouteAuthorityFence(journal, key)
	if err != nil || !found {
		return nil, ErrRouteAuthorityFenced
	}
	return &fence.Proof, nil
}

func verifyNativeStagePredecessor(journal *nodeJournal, a domain.RouteStageAssignment, previous domain.SignedRouteStageReceipt,
	key ed25519.PrivateKey,
) error {
	signer := domain.NodeRecoverySigner{Scope: a.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	proof, err := nativeStageTakeover(journal, a, key)
	if err != nil {
		return err
	}
	if routeAuthorityHandover(a, previous) {
		return a.VerifyAuthorityHandoverPredecessor(previous, signer)
	}
	if proof != nil {
		return a.VerifyTakeoverPredecessor(previous, *proof, signer)
	}
	return a.VerifyPredecessor(previous, signer)
}

func openRouteNodeJournal(path string, a domain.RouteStageAssignment, key ed25519.PrivateKey) (*nodeJournal, error) {
	journal, err := openNodeJournalRaw(path)
	if err != nil {
		return nil, err
	}
	if err := checkRouteAuthorityFence(journal, a, key); err != nil {
		journal.close()
		return nil, err
	}
	return journal, nil
}

type RouteTakeoverReader func(context.Context) (domain.RouteTakeoverChallenge, []byte, error)

func takeoverObservationAuthority(expected domain.RouteTakeoverChallenge, read RouteTakeoverReader, key ed25519.PrivateKey,
	platform string,
) (func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error), error) {
	if read == nil || len(key) != ed25519.PrivateKeySize {
		return nil, domain.ErrNodeRecoveryProof
	}
	activation := expected.Source.Measurement.Challenge.Activation
	signer := domain.NodeRecoverySigner{Scope: activation.Receipt.Permit.Target.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if activation.Receipt.Permit.Target.Platform != platform || expected.Validate(signer) != nil {
		return nil, domain.ErrNodeRecoveryProof
	}
	digest, err := activation.Digest()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, actual domain.SignedRouteStageReceipt) ([]byte, error) {
		c, projection, err := read(ctx)
		actualDigest, digestErr := actual.Digest()
		if err != nil || digestErr != nil || actualDigest != digest || !expected.Equal(c) {
			return nil, domain.ErrNodeRecoveryProof
		}
		return projection, nil
	}, nil
}

func checkRouteTakeoverTransition(journal *nodeJournal, expected domain.RouteTakeoverChallenge, key ed25519.PrivateKey) error {
	fence, found, err := readRouteAuthorityFence(journal, key)
	if err != nil || !found {
		return err
	}
	previous := fence.Proof.Measurement.Challenge
	if previous.Equal(expected) {
		return nil
	}
	source := expected.Source.Measurement.Challenge
	if previous.NextEpoch != source.Epoch || previous.NextGeneration != source.Generation || previous.NextHeadDigest != source.HeadDigest ||
		expected.NextGeneration <= previous.NextGeneration || previous.AuthorityID != expected.AuthorityID ||
		previous.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope != source.Activation.Receipt.Permit.Target.Scope ||
		previous.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Platform != source.Activation.Receipt.Permit.Target.Platform {
		return ErrRouteAuthorityFenced
	}
	return nil
}

// This is the handoff commit. The native executor has remeasured under the
// journal lock; the durable fence is written before its proof is returned.
func persistRouteTakeover(ctx context.Context, journal *nodeJournal, expected domain.RouteTakeoverChallenge,
	sample domain.SignedRouteStageObservation, key ed25519.PrivateKey, read RouteTakeoverReader,
) (domain.SignedRouteTakeover, error) {
	var empty domain.SignedRouteTakeover
	source := expected.Source.Measurement.Challenge.Activation
	signer := domain.NodeRecoverySigner{Scope: source.Receipt.Permit.Target.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if sample.Verify(signer) != nil || !sample.Observation.Matches(source) || sample.Observation.GuardChangeFence != 0 ||
		checkRouteTakeoverTransition(journal, expected, key) != nil {
		return empty, domain.ErrNodeRecoveryProof
	}
	c, projection, err := read(ctx)
	digest := sha256.Sum256(projection)
	if err != nil || !c.Equal(expected) || hex.EncodeToString(digest[:]) != source.Receipt.Permit.Assignment.ProjectedArtifactDigest {
		return empty, domain.ErrNodeRecoveryProof
	}
	fence, found, err := readRouteAuthorityFence(journal, key)
	if err != nil {
		return empty, err
	}
	if found && fence.Proof.Measurement.Challenge.Equal(expected) {
		if err := writeStageArchive(journal, routeFenceHistoryFile(expected), fence.Proof); err != nil {
			return empty, err
		}
		return fence.Proof, nil
	}
	if found {
		if err := writeStageArchive(journal, routeFenceHistoryFile(fence.Proof.Measurement.Challenge), fence.Proof); err != nil {
			return empty, err
		}
	}
	proof, err := domain.SignRouteTakeover(domain.RouteTakeoverMeasurement{Version: domain.RouteTakeoverMeasurementVersion, Challenge: expected,
		ObservedAt: sample.Observation.ObservedAt, ObservationDigest: sample.Observation.ObservationDigest, JournalDigest: expected.Source.Measurement.JournalDigest}, key)
	if err != nil {
		return empty, err
	}
	if err := journal.writeRecord(routeAuthorityFenceFile, routeStageJournalLimit, routeAuthorityFence{routeAuthorityFenceVersion, signer.PublicKey, proof}); err != nil {
		return empty, err
	}
	if err := writeStageArchive(journal, routeFenceHistoryFile(expected), proof); err != nil {
		return empty, err
	}
	return proof, nil
}

// signRouteStageReceipt signs a stage receipt and, for a successful one, is the
// commit point that records the artifact's authority position. Failure
// receipts never advance it.
func signRouteStageReceipt(receipt domain.RouteStageReceipt, key ed25519.PrivateKey) (domain.SignedRouteStageReceipt, error) {
	signed, err := domain.SignRouteStageReceipt(receipt, key)
	if err != nil || receipt.FailureCode != "" {
		return signed, err
	}
	if registry := routeAuthorityRegistry.Load(); registry != nil {
		a := receipt.Permit.Assignment
		if err := registry.Record(a.AuthorityID, a.Epoch, a.AuthorityGeneration); err != nil {
			return domain.SignedRouteStageReceipt{}, errors.Join(ErrRouteAuthorityFenced, err)
		}
	}
	return signed, nil
}

// routeAuthorityHandover reports that an assignment comes from a trusted,
// active authority other than the one that issued the installed predecessor
// and is not older than that authority's own recorded position: its first
// publication over the other authority's work. It never applies without a
// registry, so single-authority nodes keep the strict continuation rules.
func routeAuthorityHandover(a domain.RouteStageAssignment, previous domain.SignedRouteStageReceipt) bool {
	registry := routeAuthorityRegistry.Load()
	return registry != nil && a.AuthorityID != previous.Receipt.Permit.Assignment.AuthorityID &&
		registry.Check(a.AuthorityID, a.Epoch, a.AuthorityGeneration) == nil
}

// checkAuthorityPosition is the read-only admission test for artifacts that
// carry only an authority id, epoch and generation (permits). Without a
// registry every artifact passes, as before.
func checkAuthorityPosition(authorityID, epoch string, generation uint64) error {
	if registry := routeAuthorityRegistry.Load(); registry != nil {
		if err := registry.Check(authorityID, epoch, generation); err != nil {
			return errors.Join(ErrRouteAuthorityFenced, err)
		}
	}
	return nil
}

// recordAuthorityPosition advances the authority's mark at an artifact's
// commit point (after its receipt exists and is durable).
func recordAuthorityPosition(authorityID, epoch string, generation uint64) error {
	if registry := routeAuthorityRegistry.Load(); registry != nil {
		if err := registry.Record(authorityID, epoch, generation); err != nil {
			return errors.Join(ErrRouteAuthorityFenced, err)
		}
	}
	return nil
}

// authorityHandover reports that an artifact of the current authority
// replaces one installed under previousAuthority: different authorities, the
// new one trusted, active and not older than its own recorded position.
func authorityHandover(currentAuthority, previousAuthority, epoch string, generation uint64) bool {
	registry := routeAuthorityRegistry.Load()
	return registry != nil && previousAuthority != "" && currentAuthority != previousAuthority &&
		registry.Check(currentAuthority, epoch, generation) == nil
}
