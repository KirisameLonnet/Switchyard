package rulesourcerefresh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"switchyard/internal/adapters/rulesource"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

var (
	ErrTargetInvalid      = errors.New("invalid IP rule-source refresh target")
	ErrSourceUnregistered = errors.New("the refresh target names an unregistered IP rule source")
	ErrCandidateMissing   = errors.New("no unpublished rule-source candidate matches")
)

// Target is one operator-configured HTTPS refresh. The source must already be
// registered for the library; this configuration supplies transport and
// publication policy only.
type Target struct {
	TenantID    string
	LibraryID   string
	SourceID    string
	URL         string
	Interval    time.Duration
	Mode        string
	DropPercent int
}

func (t Target) Scope() domain.RuleSourceRefreshScope {
	return domain.RuleSourceRefreshScope{TenantID: t.TenantID, LibraryID: t.LibraryID, SourceID: t.SourceID}
}

// Valid accepts only HTTPS URLs without user info or fragments, so persisted
// records never carry credentials and the fetcher can re-validate the origin.
func (t Target) Valid() bool {
	if !t.Scope().Valid() || t.Interval < time.Minute || t.Interval > 24*365*time.Hour ||
		(t.Mode != domain.RuleSourceRefreshAuto && t.Mode != domain.RuleSourceRefreshManual) ||
		t.DropPercent < 1 || t.DropPercent > 100 {
		return false
	}
	u, err := url.Parse(t.URL)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && u.Host == u.Hostname()
}

type Store interface {
	RuleSourceRegistration(context.Context, string, string) (domain.ObjectLibrarySourcesRegistration, error)
	LookupRuleSourceRefresh(context.Context, domain.RuleSourceRefreshScope) (domain.RuleSourceRefreshRecord, int64, error)
	SaveRuleSourceRefresh(context.Context, domain.RuleSourceRefreshRecord, int64) error
	PublishRuleSourceVersion(context.Context, string, string, domain.IPRuleSourceVersion, uint64) (uint64, error)
}

// Fetcher is the shared approved-origin HTTPS fetcher.
type Fetcher interface {
	FetchIP(context.Context, string, rulesource.IPImport) (domain.IPRuleSourceVersion, error)
}

type Service struct {
	store   Store
	fetcher Fetcher
	now     func() time.Time
	// follow and publisher are present only when the control plane can also
	// advance the object library and its following policies. A source-only
	// execution leaves them nil and the refresh stops at the source version.
	follow    FollowStore
	publisher Publisher
	// actor is the control-plane service identity. It must hold the ordinary
	// commit and read grants for the library and each following policy.
	actor string
	// drafts remembers failed draft syncs for later cycles of this process.
	drafts *pendingDrafts
}

// WithPropagation enables the end-to-end publish chain. It reports no error
// when the source-only path is used, so deployment can enable it later.
func (s *Service) WithPropagation(follow FollowStore, publisher Publisher, actor string) (*Service, error) {
	if s == nil || follow == nil || publisher == nil || actor == "" {
		return nil, controller.ErrServiceNotConfigured
	}
	configured := *s
	configured.follow, configured.publisher, configured.actor = follow, publisher, actor
	configured.drafts = &pendingDrafts{}
	return &configured, nil
}

// New builds the refresh service. A nil fetcher is allowed only for the
// confirmation path, which never touches the network.
func New(store Store, fetcher Fetcher) (*Service, error) {
	if store == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	return &Service{store: store, fetcher: fetcher, now: func() time.Time { return time.Now().UTC() }}, nil
}

// Refresh fetches one source and either publishes it, stages it for manual
// confirmation, or records a bounded rejection while retaining the prior
// registered version. Faults are returned so the caller can log them; they are
// also persisted for status queries.
func (s *Service) Refresh(ctx context.Context, target Target) (domain.RuleSourceRefreshRecord, error) {
	var empty domain.RuleSourceRefreshRecord
	if s == nil || s.store == nil || ctx == nil || !target.Valid() {
		return empty, ErrTargetInvalid
	}
	if s.fetcher == nil {
		return empty, controller.ErrServiceNotConfigured
	}
	registration, err := s.store.RuleSourceRegistration(ctx, target.TenantID, target.LibraryID)
	if err != nil {
		return empty, err
	}
	prior, found := findSource(registration, target.SourceID)
	if !found {
		// Keep the operator-visible attempt even though there is no version to
		// compare against; nothing is published for an unknown source.
		record, revision, readErr := s.store.LookupRuleSourceRefresh(ctx, target.Scope())
		if readErr != nil {
			return empty, readErr
		}
		record.SchemaVersion, record.Scope = domain.RuleSourceRefreshSchema, target.Scope()
		record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: s.stamp().Format(time.RFC3339), Outcome: domain.RuleSourceRefreshRejected,
			Fault: domain.RuleSourceFaultUnregistered, SourceURL: recordedURL(target.URL)}
		observability.Event("rule-source-refresh", domain.RuleSourceRefreshRejected)
		if saveErr := s.save(ctx, record, revision); saveErr != nil {
			return record, saveErr
		}
		return record, ErrSourceUnregistered
	}
	record, revision, err := s.store.LookupRuleSourceRefresh(ctx, target.Scope())
	if err != nil {
		return empty, err
	}
	record.SchemaVersion, record.Scope = domain.RuleSourceRefreshSchema, target.Scope()
	if prior.Signer != "" || prior.Signature != "" {
		// A refreshed body cannot reproduce the operator's signature. Silently
		// replacing a signed version would drop its attestation, so retain it.
		return s.recordRejection(ctx, record, revision, target, domain.RuleSourceFaultSigned, s.stamp())
	}
	now := s.stamp()
	stamp := now.Format("20060102T150405Z")
	fetched, fetchErr := s.fetcher.FetchIP(ctx, target.URL, rulesource.IPImport{
		TenantID: target.TenantID, SourceID: target.SourceID, GroupID: prior.GroupID,
		Format: compiler.IPRuleSourceFormat, UpstreamVersion: "refresh-" + stamp, ImportedAt: now.Format(time.RFC3339),
	})
	if fetchErr != nil {
		return s.recordRejection(ctx, record, revision, target, faultForFetch(fetchErr), now)
	}
	sharpDrop := len(prior.Prefixes) > 0 && len(fetched.Prefixes)*100 < len(prior.Prefixes)*(100-target.DropPercent)
	if sharpDrop {
		return s.recordRejection(ctx, record, revision, target, domain.RuleSourceFaultSharpDrop, now)
	}
	diff := domain.ComputeRuleSourceDiff(prior.Prefixes, fetched.Prefixes)
	if fetched.UpstreamDigest == prior.UpstreamDigest {
		// The fetched version is already registered. The publish chain may still
		// be incomplete from an earlier attempt, so resume it before reporting
		// the source as unchanged. ErrNoAdvance means there is nothing left.
		propagation, propagationErr := s.propagate(ctx, target, fetched)
		switch {
		case propagationErr == nil && (propagation.LibraryRevision != 0 || len(propagation.Policies) != 0):
			record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: now.Format(time.RFC3339), Outcome: domain.RuleSourceRefreshPublished,
				SourceURL: recordedURL(target.URL), Sha256: fetched.UpstreamDigest, Prefixes: len(fetched.Prefixes), Diff: &diff}
			record.Propagation = propagationPointer(propagation)
			if err := s.save(ctx, record, revision); err != nil {
				return empty, err
			}
			observability.Event("rule-source-refresh", domain.RuleSourceRefreshPublished)
			return record, nil
		case propagationErr != nil && !errors.Is(propagationErr, ErrNoAdvance):
			record.Propagation = propagationPointer(propagation)
			record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: now.Format(time.RFC3339), Outcome: domain.RuleSourceRefreshRejected,
				Fault: domain.RuleSourceFaultPropagation, SourceURL: recordedURL(target.URL), Sha256: fetched.UpstreamDigest,
				Prefixes: len(fetched.Prefixes), Diff: &diff}
			if err := s.save(ctx, record, revision); err != nil {
				return record, err
			}
			observability.Event("rule-source-refresh", domain.RuleSourceRefreshRejected)
			return record, fmt.Errorf("%w: %s: %w", ErrFetchRejected, domain.RuleSourceFaultPropagation, propagationErr)
		}
		record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: now.Format(time.RFC3339), Outcome: domain.RuleSourceRefreshUnchanged,
			SourceURL: recordedURL(target.URL), Sha256: fetched.UpstreamDigest, Prefixes: len(fetched.Prefixes)}
		if err := s.save(ctx, record, revision); err != nil {
			return empty, err
		}
		observability.Event("rule-source-refresh", domain.RuleSourceRefreshUnchanged)
		return record, nil
	}
	if target.Mode == domain.RuleSourceRefreshManual {
		record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: now.Format(time.RFC3339), Outcome: domain.RuleSourceRefreshPending,
			SourceURL: recordedURL(target.URL), Sha256: fetched.UpstreamDigest, Prefixes: len(fetched.Prefixes), Diff: &diff}
		record.Candidate = &domain.RuleSourceRefreshCandidate{Source: fetched, Diff: diff, StagedAt: now.Format(time.RFC3339)}
		if err := s.save(ctx, record, revision); err != nil {
			return empty, err
		}
		observability.Event("rule-source-refresh", domain.RuleSourceRefreshPending)
		return record, nil
	}
	generation, err := s.store.PublishRuleSourceVersion(ctx, target.TenantID, target.LibraryID, fetched, registration.Generation)
	if err != nil {
		if errors.Is(err, domain.ErrRuleSourceRefreshConflict) {
			return s.recordRejection(ctx, record, revision, target, domain.RuleSourceFaultConflict, now)
		}
		return empty, err
	}
	propagation, propagationErr := s.propagate(ctx, target, fetched)
	if propagationErr != nil {
		// The source generation itself is immutable and stays registered. The
		// failed attempt records which revisions the chain did advance, so an
		// operator can see it and retry from there or roll back by revision.
		record.Propagation = propagationPointer(propagation)
		record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: now.Format(time.RFC3339), Outcome: domain.RuleSourceRefreshRejected,
			Fault: domain.RuleSourceFaultPropagation, SourceURL: recordedURL(target.URL), Sha256: fetched.UpstreamDigest,
			Prefixes: len(fetched.Prefixes), Generation: generation, Diff: &diff}
		if saveErr := s.save(ctx, record, revision); saveErr != nil {
			return record, saveErr
		}
		observability.Event("rule-source-refresh", domain.RuleSourceRefreshRejected)
		return record, fmt.Errorf("%w: %s: %w", ErrFetchRejected, domain.RuleSourceFaultPropagation, propagationErr)
	}
	record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: now.Format(time.RFC3339), Outcome: domain.RuleSourceRefreshPublished,
		SourceURL: recordedURL(target.URL), Sha256: fetched.UpstreamDigest, Prefixes: len(fetched.Prefixes), Generation: generation, Diff: &diff}
	record.Candidate = nil
	record.Propagation = propagationPointer(propagation)
	if err := s.save(ctx, record, revision); err != nil {
		return empty, err
	}
	observability.Event("rule-source-refresh", domain.RuleSourceRefreshPublished)
	return record, nil
}

// propagate runs the end-to-end chain when the control plane enables it. A
// service without propagation keeps the source-version-only behavior so the
// fetch layer stays usable in isolation.
func (s *Service) propagate(ctx context.Context, target Target, source domain.IPRuleSourceVersion) (Propagation, error) {
	if s.follow == nil || s.publisher == nil {
		return Propagation{}, nil
	}
	return s.Propagate(ctx, target, source)
}

func propagationPointer(value Propagation) *Propagation {
	if value.LibraryRevision == 0 && len(value.Policies) == 0 {
		return nil
	}
	return &value
}

// recordedURL keeps the origin and path but drops any query string, which an
// upstream feed may use to carry a token.
func recordedURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	parsed.RawQuery, parsed.ForceQuery = "", false
	return parsed.String()
}

func (s *Service) recordRejection(ctx context.Context, record domain.RuleSourceRefreshRecord, revision int64, target Target, fault string, now time.Time) (domain.RuleSourceRefreshRecord, error) {
	record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: now.Format(time.RFC3339), Outcome: domain.RuleSourceRefreshRejected,
		Fault: fault, SourceURL: recordedURL(target.URL)}
	if err := s.save(ctx, record, revision); err != nil {
		return record, err
	}
	observability.Event("rule-source-refresh", domain.RuleSourceRefreshRejected)
	return record, fmt.Errorf("%w: %s", ErrFetchRejected, fault)
}

// ErrFetchRejected marks a retained previous version, with Fault naming the
// bounded reason.
var ErrFetchRejected = errors.New("rule-source refresh retained the previous version")

// Status returns the persisted record for one configured target.
func (s *Service) Status(ctx context.Context, scope domain.RuleSourceRefreshScope) (domain.RuleSourceRefreshRecord, error) {
	if s == nil || s.store == nil || ctx == nil || !scope.Valid() {
		return domain.RuleSourceRefreshRecord{}, ErrTargetInvalid
	}
	record, _, err := s.store.LookupRuleSourceRefresh(ctx, scope)
	return record, err
}

// Confirm publishes the staged candidate when its digest still matches what
// the operator reviewed. It never publishes a different fetched body.
func (s *Service) Confirm(ctx context.Context, scope domain.RuleSourceRefreshScope, digest string) (uint64, error) {
	if s == nil || s.store == nil || ctx == nil || !scope.Valid() || len(digest) != sha256.Size*2 || digest != strings.ToLower(digest) {
		return 0, ErrTargetInvalid
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return 0, ErrTargetInvalid
	}
	record, revision, err := s.store.LookupRuleSourceRefresh(ctx, scope)
	if err != nil {
		return 0, err
	}
	if record.Candidate == nil || record.Candidate.Source.UpstreamDigest != digest {
		return 0, ErrCandidateMissing
	}
	registration, err := s.store.RuleSourceRegistration(ctx, scope.TenantID, scope.LibraryID)
	if err != nil {
		return 0, err
	}
	generation, err := s.store.PublishRuleSourceVersion(ctx, scope.TenantID, scope.LibraryID, record.Candidate.Source, registration.Generation)
	if err != nil {
		return 0, err
	}
	diff := record.Candidate.Diff
	candidate := record.Candidate.Source
	propagation, propagationErr := s.propagate(ctx, Target{TenantID: scope.TenantID, LibraryID: scope.LibraryID, SourceID: scope.SourceID,
		URL: recordedURL(record.LastAttempt.SourceURL), Interval: time.Minute, Mode: domain.RuleSourceRefreshManual, DropPercent: domain.RuleSourceRefreshDefaultDropPercent}, candidate)
	if propagationErr != nil {
		record.Propagation = propagationPointer(propagation)
		record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: s.stamp().Format(time.RFC3339), Outcome: domain.RuleSourceRefreshRejected,
			Fault: domain.RuleSourceFaultPropagation, Sha256: digest, Prefixes: len(candidate.Prefixes), Generation: generation, Diff: &diff}
		if saveErr := s.save(ctx, record, revision); saveErr != nil {
			return 0, saveErr
		}
		observability.Event("rule-source-refresh", domain.RuleSourceRefreshRejected)
		return 0, fmt.Errorf("%w: %s: %w", ErrFetchRejected, domain.RuleSourceFaultPropagation, propagationErr)
	}
	record.LastAttempt = &domain.RuleSourceRefreshAttempt{At: s.stamp().Format(time.RFC3339), Outcome: domain.RuleSourceRefreshPublished,
		Sha256: digest, Prefixes: len(candidate.Prefixes), Generation: generation, Diff: &diff}
	record.Propagation = propagationPointer(propagation)
	record.Candidate = nil
	if err := s.save(ctx, record, revision); err != nil {
		return 0, err
	}
	observability.Event("rule-source-refresh", domain.RuleSourceRefreshPublished)
	return generation, nil
}

// save records an outcome even when the attempt used up its deadline, for
// example while waiting for a node preflight. An unrecorded attempt stays due
// and would be repeated on every poll instead of on the target's interval.
func (s *Service) save(ctx context.Context, record domain.RuleSourceRefreshRecord, revision int64) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.store.SaveRuleSourceRefresh(ctx, record, revision)
}

func (s *Service) stamp() time.Time {
	if s.now == nil {
		return time.Now().UTC()
	}
	return s.now().UTC()
}

func findSource(registration domain.ObjectLibrarySourcesRegistration, sourceID string) (domain.IPRuleSourceVersion, bool) {
	for _, source := range registration.Sources.Sources {
		if source.SourceID == sourceID {
			return source, true
		}
	}
	return domain.IPRuleSourceVersion{}, false
}

func faultForFetch(err error) string {
	switch {
	case errors.Is(err, rulesource.ErrSourceEmpty):
		return domain.RuleSourceFaultEmpty
	case errors.Is(err, rulesource.ErrSourceOrigin):
		return domain.RuleSourceFaultOrigin
	case errors.Is(err, rulesource.ErrSourceSize):
		return domain.RuleSourceFaultOversized
	case errors.Is(err, rulesource.ErrSourceFetch):
		return domain.RuleSourceFaultNetwork
	default:
		return domain.RuleSourceFaultFormat
	}
}
