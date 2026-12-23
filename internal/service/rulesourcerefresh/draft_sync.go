package rulesourcerefresh

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"switchyard/internal/domain"
)

const (
	draftSyncAttempts = 2
	draftSyncTimeout  = 10 * time.Second
)

type draftSyncer interface {
	SyncPolicyDraft(context.Context, FollowingPolicy, []byte, string) error
}

// pendingDraft is the exact saved draft a failed sync had proven unedited, and
// the publication this service made from it.
type pendingDraft struct {
	draftRevision   uint64
	draftDigest     string
	publishedDigest string
}

// pendingDrafts lives in process memory. After a restart the proof is gone and
// a stale draft can no longer be told apart from a user's edit, so it is left
// alone.
type pendingDrafts struct {
	mu      sync.Mutex
	entries map[string]pendingDraft
}

func (p *pendingDrafts) set(key string, value pendingDraft) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries == nil {
		p.entries = map[string]pendingDraft{}
	}
	p.entries[key] = value
}

func (p *pendingDrafts) get(key string) (pendingDraft, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	value, ok := p.entries[key]
	return value, ok
}

func (p *pendingDrafts) remove(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.entries, key)
}

// syncDraft retries immediately a bounded number of times. The store compares
// the draft revision and digest, so a concurrent user edit always wins. The
// publication already happened, so the sync does not inherit its deadline.
func (s *Service) syncDraft(ctx context.Context, syncer draftSyncer, policy FollowingPolicy, content []byte) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), draftSyncTimeout)
	defer cancel()
	var err error
	for range draftSyncAttempts {
		if err = syncer.SyncPolicyDraft(ctx, policy, content, s.actor); err == nil || errors.Is(err, domain.ErrPolicyPackageRevision) {
			break
		}
	}
	return err
}

// syncPublishedDraft advances the saved draft after a publication, but only
// when the draft was never published or equals the previous publication.
func (s *Service) syncPublishedDraft(ctx context.Context, tenant string, policy FollowingPolicy, content []byte) {
	syncer, ok := s.publisher.(draftSyncer)
	if !ok || policy.DraftRevision == 0 {
		return
	}
	key := tenant + "/" + policy.ResourceID
	if policy.PublishedRevision != 0 && policy.DraftDigest != policy.PublishedDigest {
		// Only a draft an earlier failed sync proved unedited stays eligible.
		entry, found := s.drafts.get(key)
		if !found || entry.draftRevision != policy.DraftRevision || entry.draftDigest != policy.DraftDigest {
			s.drafts.remove(key)
			slog.Warn("rule source refresh left a policy draft unsynced: it cannot be proven unedited",
				"tenant", tenant, "resource", policy.ResourceID, "draftRevision", policy.DraftRevision)
			return
		}
	}
	// A still-pending draft follows the newest publication on the next cycle.
	pending := pendingDraft{draftRevision: policy.DraftRevision, draftDigest: policy.DraftDigest, publishedDigest: digestBytes(content)}
	if err := s.syncDraft(ctx, syncer, policy, content); err != nil {
		s.drafts.set(key, pending)
		logDraftSyncFailure(tenant, policy, err)
		return
	}
	s.drafts.remove(key)
}

// retryDraftSync completes a remembered sync when neither the draft nor the
// publication changed since. It updates policy to the saved draft on success.
func (s *Service) retryDraftSync(ctx context.Context, tenant string, policy *FollowingPolicy) {
	syncer, ok := s.publisher.(draftSyncer)
	if !ok {
		return
	}
	key := tenant + "/" + policy.ResourceID
	entry, pending := s.drafts.get(key)
	if !pending {
		return
	}
	// policy.Draft is the published content once a package was published.
	if policy.DraftRevision != entry.draftRevision || policy.DraftDigest != entry.draftDigest ||
		policy.PublishedDigest != entry.publishedDigest || digestBytes(policy.Draft) != entry.publishedDigest {
		s.drafts.remove(key)
		slog.Warn("rule source refresh abandoned a draft sync: the draft or publication changed",
			"tenant", tenant, "resource", policy.ResourceID)
		return
	}
	if err := s.syncDraft(ctx, syncer, *policy, policy.Draft); err != nil {
		logDraftSyncFailure(tenant, *policy, err)
		return
	}
	s.drafts.remove(key)
	policy.DraftRevision++
	policy.DraftDigest = entry.publishedDigest
}

// logDraftSyncFailure names only identifiers and a bounded reason; store errors
// are not copied into the log.
func logDraftSyncFailure(tenant string, policy FollowingPolicy, err error) {
	reason := "store-error"
	switch {
	case errors.Is(err, domain.ErrPolicyPackageRevision):
		reason = "draft-changed"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "timeout"
	}
	slog.Warn("rule source refresh could not sync a policy draft",
		"tenant", tenant, "resource", policy.ResourceID, "draftRevision", policy.DraftRevision, "reason", reason)
}
