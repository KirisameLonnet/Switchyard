package rulesourcerefresh

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// followFake is both the follow store and the publisher, with the draft
// revision/digest comparison of the real package store.
type followFake struct {
	library   domain.ObjectLibraryIntent
	revision  uint64
	policies  []FollowingPolicy
	drafts    map[string][]byte
	submitted []string
	failSync  int
	syncCalls int
}

func newFollowFake(t *testing.T, seed domain.IPRuleSourceVersion) *followFake {
	t.Helper()
	library, err := compiler.ParseObjectLibraryIntent("tenant-a", []byte(`{"schemaVersion":"switchyard.object-library.v1","tenantId":"tenant-a",
		"libraryId":"library-a","addressGroups":[],"ruleSources":[{"sourceId":"chnroutes","groupId":"chnroutes-group",
		"upstreamVersion":"seed","upstreamSha256":"`+seed.UpstreamDigest+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return &followFake{library: library, revision: 1, drafts: map[string][]byte{}}
}

func mirrorDraft(prefix string) []byte {
	return []byte(`{"addressGroups":[{"id":"chnroutes-group","members":[{"id":"prefix:` + prefix + `","prefix":"` + prefix + `"}],"tenantId":"tenant-a"}],` +
		`"defaultAction":{"kind":"block"},"rules":[{"action":{"kind":"block"},"id":"chnroutes","match":{"sourceGroups":[{"groupId":"chnroutes-group","tenantId":"tenant-a"}]},"order":1}],` +
		`"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a"}`)
}

// addPublished adds a follower whose draft equals its publication.
func (f *followFake) addPublished(resource string, content []byte) {
	f.drafts[resource] = content
	f.policies = append(f.policies, FollowingPolicy{ResourceID: resource, DraftRevision: 1, DraftDigest: digestBytes(content),
		PublishedRevision: 1, PublishedDigest: digestBytes(content), Draft: content})
}

func (f *followFake) policy(resource string) *FollowingPolicy {
	return &f.policies[slices.IndexFunc(f.policies, func(p FollowingPolicy) bool { return p.ResourceID == resource })]
}

func (f *followFake) CurrentObjectLibrary(context.Context, string, string) (domain.ObjectLibraryIntent, uint64, string, error) {
	raw, err := compiler.CanonicalObjectLibrary(f.library)
	return f.library, f.revision, digestBytes(raw), err
}

func (f *followFake) ListFollowingPolicies(context.Context, string, string) ([]FollowingPolicy, error) {
	return slices.Clone(f.policies), nil
}

func (f *followFake) Preview(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
	return controller.PreviewIntentResult{PlanHash: "plan"}, nil
}

func (f *followFake) SubmitPolicy(_ context.Context, request controller.CommitRequest) (controller.CommitResult, error) {
	p := f.policy(request.ResourceID)
	p.PublishedRevision++
	p.PublishedDigest, p.Draft = digestBytes(request.Content), request.Content
	f.submitted = append(f.submitted, request.ResourceID)
	return controller.CommitResult{Revision: p.PublishedRevision}, nil
}

func (f *followFake) PreviewObjectLibrary(context.Context, controller.PreviewIntentRequest) (controller.ObjectLibraryPreview, error) {
	return controller.ObjectLibraryPreview{PlanHash: "plan"}, nil
}

func (f *followFake) SubmitObjectLibrary(_ context.Context, request controller.CommitRequest) (controller.CommitResult, error) {
	library, err := compiler.ParseObjectLibraryIntent("tenant-a", request.Content)
	if err != nil {
		return controller.CommitResult{}, err
	}
	f.library = library
	f.revision++
	return controller.CommitResult{Revision: f.revision}, nil
}

func (f *followFake) SyncPolicyDraft(_ context.Context, policy FollowingPolicy, content []byte, _ string) error {
	f.syncCalls++
	if f.failSync > 0 {
		f.failSync--
		return errors.New("unavailable")
	}
	p := f.policy(policy.ResourceID)
	if p.DraftRevision != policy.DraftRevision || p.DraftDigest != policy.DraftDigest {
		return domain.ErrPolicyPackageRevision
	}
	f.drafts[p.ResourceID] = content
	p.DraftRevision++
	p.DraftDigest = digestBytes(content)
	return nil
}

const refreshedBody = "1.0.1.0/24\n1.0.16.0/20\n"

func followingService(t *testing.T, fake *followFake) (*Service, domain.IPRuleSourceVersion) {
	t.Helper()
	service, err := New(newMemoryStore(t), &scriptedFetcher{})
	if err != nil {
		t.Fatal(err)
	}
	service, err = service.WithPropagation(fake, fake, "refresh-actor")
	if err != nil {
		t.Fatal(err)
	}
	return service, seededSource(t, refreshedBody)
}

func TestPropagateCompletesAFailedDraftSyncLater(t *testing.T) {
	fake := newFollowFake(t, seededSource(t, chnroutesBody))
	fake.addPublished("policy-a", mirrorDraft("1.0.1.0/24"))
	fake.failSync = draftSyncAttempts
	service, source := followingService(t, fake)
	if _, err := service.Propagate(t.Context(), target(domain.RuleSourceRefreshAuto), source); err != nil {
		t.Fatal(err)
	}
	if p := fake.policy("policy-a"); p.DraftDigest == p.PublishedDigest || fake.syncCalls != draftSyncAttempts {
		t.Fatalf("sync should have failed after bounded attempts: %d", fake.syncCalls)
	}
	if _, err := service.Propagate(t.Context(), target(domain.RuleSourceRefreshAuto), source); !errors.Is(err, ErrNoAdvance) {
		t.Fatal(err)
	}
	if p := fake.policy("policy-a"); p.DraftDigest != p.PublishedDigest || !bytes.Equal(fake.drafts["policy-a"], p.Draft) {
		t.Fatal("the stale draft was not synced by the next cycle")
	}
}

func TestPropagateFollowsAPendingDraftToANewerPublication(t *testing.T) {
	fake := newFollowFake(t, seededSource(t, chnroutesBody))
	fake.addPublished("policy-a", mirrorDraft("1.0.1.0/24"))
	fake.failSync = 2 * draftSyncAttempts
	service, source := followingService(t, fake)
	if _, err := service.Propagate(t.Context(), target(domain.RuleSourceRefreshAuto), source); err != nil {
		t.Fatal(err)
	}
	// The retry at the start of this cycle fails too; the sync after the newer
	// publication still knows the draft is unedited.
	fake.failSync = draftSyncAttempts
	newer := seededSource(t, "1.0.1.0/24\n1.0.32.0/19\n")
	if _, err := service.Propagate(t.Context(), target(domain.RuleSourceRefreshAuto), newer); err != nil {
		t.Fatal(err)
	}
	if p := fake.policy("policy-a"); p.PublishedRevision != 3 || p.DraftDigest != p.PublishedDigest {
		t.Fatalf("draft not at the newest publication: %+v", p.PublishedRevision)
	}
}

func TestPropagateNeverOverwritesAnEditedDraft(t *testing.T) {
	for name, restart := range map[string]bool{"edited after failed sync": false, "no proof after restart": true} {
		t.Run(name, func(t *testing.T) {
			fake := newFollowFake(t, seededSource(t, chnroutesBody))
			fake.addPublished("policy-a", mirrorDraft("1.0.1.0/24"))
			fake.failSync = draftSyncAttempts
			service, source := followingService(t, fake)
			if _, err := service.Propagate(t.Context(), target(domain.RuleSourceRefreshAuto), source); err != nil {
				t.Fatal(err)
			}
			if restart {
				service, _ = followingService(t, fake)
			} else {
				edited := mirrorDraft("198.51.100.0/24")
				p := fake.policy("policy-a")
				p.DraftRevision, p.DraftDigest = p.DraftRevision+1, digestBytes(edited)
				fake.drafts["policy-a"] = edited
			}
			want := fake.drafts["policy-a"]
			for _, body := range []string{refreshedBody, "1.0.1.0/24\n1.0.32.0/19\n"} {
				_, err := service.Propagate(t.Context(), target(domain.RuleSourceRefreshAuto), seededSource(t, body))
				if err != nil && !errors.Is(err, ErrNoAdvance) {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(fake.drafts["policy-a"], want) || fake.syncCalls != draftSyncAttempts {
				t.Fatalf("unproven draft was synced: calls=%d", fake.syncCalls)
			}
		})
	}
}

// A follower through DNS domain groups only is accepted by validateFollow (the
// library is in IntentObjectLibraryIDs) and has nothing for a refresh to rewrite.
func TestPropagateSkipsDomainGroupOnlyFollower(t *testing.T) {
	fake := newFollowFake(t, seededSource(t, chnroutesBody))
	dns := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],
		"rules":[{"id":"dns","order":1,"match":{"destinationDomainGroups":[{"tenantId":"tenant-a","libraryId":"library-a","groupId":"domains","revision":"1","sha256":"` +
		digestOf("domains") + `"}]},"action":{"kind":"block"}}]}`)
	ids, err := compiler.IntentObjectLibraryIDs("tenant-a", dns)
	if err != nil || !slices.Contains(ids, "library-a") {
		t.Fatalf("follow validation would reject the draft: %v %v", ids, err)
	}
	fake.addPublished("policy-a-dns", dns)
	fake.addPublished("policy-b", mirrorDraft("1.0.1.0/24"))
	service, source := followingService(t, fake)
	result, err := service.Propagate(t.Context(), target(domain.RuleSourceRefreshAuto), source)
	if err != nil {
		t.Fatal(err)
	}
	if result.LibraryRevision != 2 || !slices.Equal(fake.submitted, []string{"policy-b"}) {
		t.Fatalf("propagation: %+v submitted=%v", result, fake.submitted)
	}
}

// blockedPreview models a node preflight that outlasts the cycle deadline.
type blockedPreview struct{ *followFake }

func (blockedPreview) Preview(ctx context.Context, _ controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
	<-ctx.Done()
	return controller.PreviewIntentResult{}, ctx.Err()
}

type contextStore struct{ *memoryStore }

func (s contextStore) SaveRuleSourceRefresh(ctx context.Context, record domain.RuleSourceRefreshRecord, revision int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.memoryStore.SaveRuleSourceRefresh(ctx, record, revision)
}

func TestRefreshRecordsAnAttemptThatExhaustedItsDeadline(t *testing.T) {
	seed := seededSource(t, chnroutesBody)
	fake := newFollowFake(t, seed)
	fake.addPublished("policy-a", mirrorDraft("1.0.1.0/24"))
	store := contextStore{newMemoryStore(t, seed)}
	service, err := New(store, &scriptedFetcher{body: []byte("1.0.1.0/24\n1.0.2.0/23\n1.0.16.0/20\n")})
	if err != nil {
		t.Fatal(err)
	}
	service, err = service.WithPropagation(fake, blockedPreview{fake}, "refresh-actor")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := service.Refresh(ctx, target(domain.RuleSourceRefreshAuto)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("refresh: %v", err)
	}
	if record := lastRecord(t, store, target(domain.RuleSourceRefreshAuto).Scope()); record.LastAttempt == nil {
		t.Fatal("attempt was not recorded, so the target stays due on every poll")
	}
}
