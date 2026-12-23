package rulesourcerefresh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// ErrNoAdvance reports that the library already pins the refreshed content and
// every following policy is current, so a refresh has nothing left to publish.
var ErrNoAdvance = errors.New("the refreshed source already matches the published library")

// FollowStore reads the pieces a propagation needs from the intent authority.
// Every method is an internal control-writer read; actor authorization stays
// in the ordinary preview/commit path below.
type FollowStore interface {
	CurrentObjectLibrary(context.Context, string, string) (domain.ObjectLibraryIntent, uint64, string, error)
	ListFollowingPolicies(context.Context, string, string) ([]FollowingPolicy, error)
}

// FollowingPolicy mirrors the saved draft a refresh must re-pin, plus the
// policy's current published revision. A zero published revision means the
// package was never published, so the propagation creates its first revision.
type FollowingPolicy struct {
	ResourceID        string
	Name              string
	DraftRevision     uint64
	DraftDigest       string
	PublishedRevision uint64
	PublishedDigest   string
	Draft             []byte
}

// Publisher submits a candidate for one resource exactly like an operator
// edit: preview with the expected revision, then commit with that PlanHash.
type Publisher interface {
	Preview(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error)
	SubmitPolicy(context.Context, controller.CommitRequest) (controller.CommitResult, error)
	PreviewObjectLibrary(context.Context, controller.PreviewIntentRequest) (controller.ObjectLibraryPreview, error)
	SubmitObjectLibrary(context.Context, controller.CommitRequest) (controller.CommitResult, error)
}

// Propagation is the domain projection recorded on the refresh attempt.
type Propagation = domain.RuleSourcePropagation

type PropagatedPolicy = domain.RuleSourcePolicyPropagation

func digestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// advanceObjectLibrary replaces exactly the refreshed source entry. The
// prefixes of the group it supplies come from the registered source generation
// at resolve time, so they change without being copied into the candidate.
// Manual groups and other sources stay byte-identical.
func advanceObjectLibrary(library domain.ObjectLibraryIntent, source domain.IPRuleSourceVersion) (domain.ObjectLibraryIntent, error) {
	next := library
	next.RuleSources = slices.Clone(library.RuleSources)
	index := slices.IndexFunc(next.RuleSources, func(row domain.LibraryRuleSource) bool { return row.SourceID == source.SourceID })
	if index < 0 {
		return domain.ObjectLibraryIntent{}, domain.ErrObjectLibrary
	}
	groupID := next.RuleSources[index].GroupID
	next.RuleSources[index] = domain.LibraryRuleSource{SourceID: source.SourceID, GroupID: groupID,
		UpstreamVersion: source.UpstreamVersion, UpstreamDigest: source.UpstreamDigest}
	return next.Canonical()
}

func sourceGroup(library domain.ObjectLibraryIntent, source domain.IPRuleSourceVersion) string {
	for _, row := range library.RuleSources {
		if row.SourceID == source.SourceID {
			return row.GroupID
		}
	}
	return ""
}

// slicesEqualSource reports whether the library already pins this exact
// downloaded content. The upstream version string is a fetch timestamp, so the
// content digest is the identity that decides whether the library advanced.
func slicesEqualSource(library domain.ObjectLibraryIntent, source domain.IPRuleSourceVersion) bool {
	for _, row := range library.RuleSources {
		if row.SourceID == source.SourceID {
			return row.UpstreamDigest == source.UpstreamDigest
		}
	}
	return false
}

func propagationRequestID(target Target, source domain.IPRuleSourceVersion, revision uint64) string {
	sum := sha256.Sum256([]byte("switchyard.rule-source-propagation.v1\x00" + target.TenantID + "\x00" + target.LibraryID + "\x00" +
		target.SourceID + "\x00" + source.UpstreamDigest + "\x00" + strconv.FormatUint(revision, 10)))
	return "refresh-" + hex.EncodeToString(sum[:])
}

// Propagate advances one object library to a new immutable revision which
// pins the refreshed source and then publishes every following policy against
// it. The library commit and each policy commit reuse the existing
// authorization, CAS, compilation and audit path.
//
// The chain spans several independently committed resources, so it cannot be
// one transaction. A failure therefore stops at the first resource that did
// not commit and returns the applied prefix with the error: the caller records
// which revisions advanced, and a later retry resumes from the same point
// instead of creating a second library revision. Rolling back is the ordinary
// operator flow the specification requires: submit the previous revisions as
// new content.
func (s *Service) Propagate(ctx context.Context, target Target, source domain.IPRuleSourceVersion) (Propagation, error) {
	var empty Propagation
	if s == nil || s.follow == nil || s.publisher == nil || ctx == nil || !target.Valid() || source.SourceID != target.SourceID {
		return empty, ErrTargetInvalid
	}
	if s.actor == "" {
		return empty, controller.ErrServiceNotConfigured
	}
	library, revision, digest, err := s.follow.CurrentObjectLibrary(ctx, target.TenantID, target.LibraryID)
	if err != nil {
		return empty, err
	}
	var reference domain.ObjectLibraryReference
	result := Propagation{}
	if slicesEqualSource(library, source) {
		// A previous attempt already advanced the library; resume with the
		// policies. Its own digest is the reference they must pin.
		reference = domain.ObjectLibraryReference{TenantID: target.TenantID, LibraryID: target.LibraryID,
			Revision: revision, Digest: digest}
		result = Propagation{LibraryRevision: revision}
	} else {
		next, err := advanceObjectLibrary(library, source)
		if err != nil {
			return empty, err
		}
		raw, err := compiler.CanonicalObjectLibrary(next)
		if err != nil {
			return empty, err
		}
		// Preflight every following policy against the new library bytes before
		// the library advances, so a candidate that no longer compiles leaves
		// the chain untouched. The next revision is known without committing it.
		reference = domain.ObjectLibraryReference{TenantID: target.TenantID, LibraryID: target.LibraryID,
			Revision: revision + 1, Digest: digestBytes(raw)}
		library = next
		preview, err := s.publisher.PreviewObjectLibrary(ctx, controller.PreviewIntentRequest{
			TenantID: target.TenantID, ResourceID: domain.ObjectLibraryResourceID(target.TenantID, target.LibraryID), ActorID: s.actor,
			ExpectedRevision: revision, Candidate: raw,
		})
		if err != nil {
			return empty, err
		}
		_ = preview
	}
	mirrored := map[string][]netip.Prefix{}
	if group := sourceGroup(library, source); group != "" {
		mirrored[group] = source.Prefixes
	}
	policies, err := s.follow.ListFollowingPolicies(ctx, target.TenantID, target.LibraryID)
	if err != nil {
		return result, err
	}
	// Finish draft syncs which failed earlier, before any early return.
	draftRevisions := make([]uint64, len(policies))
	for index := range policies {
		draftRevisions[index] = policies[index].DraftRevision
		s.retryDraftSync(ctx, target.TenantID, &policies[index])
	}
	rewritten := make([][]byte, len(policies))
	pending := make([]bool, len(policies))
	for index, policy := range policies {
		candidate, err := compiler.RepinFollowingPolicy(target.TenantID, target.LibraryID, reference.Revision, reference.Digest, &library, mirrored, policy.Draft)
		if errors.Is(err, compiler.ErrFollowingPolicyUnaffected) {
			continue
		}
		if err != nil {
			return result, err
		}
		if policy.PublishedRevision != 0 && string(candidate) == string(policy.Draft) {
			// This package already pins the target revision: a previous attempt
			// published it before another step failed.
			continue
		}
		if _, err := compiler.AnalyzeIntentSnapshot(target.TenantID, domain.Snapshot{Kind: domain.SnapshotIntent,
			Version: "refresh-candidate", Digest: digestBytes(candidate), Content: candidate}); err != nil {
			return result, err
		}
		rewritten[index], pending[index] = candidate, true
	}
	if result.LibraryRevision != 0 && !slices.Contains(pending, true) {
		return empty, ErrNoAdvance
	}
	if result.LibraryRevision == 0 {
		raw, err := compiler.CanonicalObjectLibrary(library)
		if err != nil {
			return result, err
		}
		preview, err := s.publisher.PreviewObjectLibrary(ctx, controller.PreviewIntentRequest{
			TenantID: target.TenantID, ResourceID: domain.ObjectLibraryResourceID(target.TenantID, target.LibraryID), ActorID: s.actor,
			ExpectedRevision: revision, Candidate: raw,
		})
		if err != nil {
			return result, err
		}
		commit, err := s.publisher.SubmitObjectLibrary(ctx, controller.CommitRequest{
			TenantID: target.TenantID, ResourceID: domain.ObjectLibraryResourceID(target.TenantID, target.LibraryID), ActorID: s.actor,
			RequestID: propagationRequestID(target, source, revision), IdempotencyKey: propagationRequestID(target, source, revision),
			Precondition: controller.UpdateRevision, ExpectedRevision: revision, PlanHash: preview.PlanHash, Content: raw,
		})
		if err != nil {
			return result, err
		}
		result = Propagation{LibraryRevision: commit.Revision, LibraryWorkID: commit.WorkID}
	}
	for index, policy := range policies {
		if !pending[index] {
			continue
		}
		precondition, expected := controller.UpdateRevision, policy.PublishedRevision
		if expected == 0 {
			precondition = controller.CreateIfAbsent
		}
		requestID := propagationRequestID(target, source, draftRevisions[index])
		policyPreview, err := s.publisher.Preview(ctx, controller.PreviewIntentRequest{
			TenantID: target.TenantID, ResourceID: policy.ResourceID, ActorID: s.actor,
			ExpectedRevision: expected, CreateIfAbsent: expected == 0, Candidate: rewritten[index],
		})
		if err != nil {
			return result, err
		}
		published, err := s.publisher.SubmitPolicy(ctx, controller.CommitRequest{
			TenantID: target.TenantID, ResourceID: policy.ResourceID, ActorID: s.actor,
			RequestID: requestID, IdempotencyKey: requestID,
			Precondition: precondition, ExpectedRevision: expected,
			PlanHash: policyPreview.PlanHash, Content: rewritten[index],
		})
		if err != nil {
			return result, err
		}
		s.syncPublishedDraft(ctx, target.TenantID, policy, rewritten[index])
		result.Policies = append(result.Policies, PropagatedPolicy{ResourceID: policy.ResourceID, Revision: published.Revision,
			WorkID: published.WorkID})
	}
	return result, nil
}
