package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"sync"
	"testing"
)

const previewBase = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`
const previewCandidate = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"route","egress":"gateway"},"rules":[],"addressGroups":[]}`

type previewReaderFunc func(context.Context, CurrentIntentRequest) (CurrentIntentRecord, error)

func (f previewReaderFunc) Get(ctx context.Context, request CurrentIntentRequest) (CurrentIntentRecord, error) {
	return f(ctx, request)
}

func previewRecord(content string, revision uint64) CurrentIntentRecord {
	sum := sha256.Sum256([]byte(content))
	return CurrentIntentRecord{TenantID: "tenant", ResourceID: "resource", Revision: revision, Digest: hex.EncodeToString(sum[:]), Content: []byte(content)}
}

func previewRequest() PreviewIntentRequest {
	return PreviewIntentRequest{TenantID: "tenant", ResourceID: "resource", ActorID: "actor", ExpectedRevision: 1, Candidate: []byte(previewCandidate)}
}

func TestPreviewIntentTwoAuthorizedReadsAndFrozenInputs(t *testing.T) {
	request := previewRequest()
	baseline := previewRecord(previewBase, 1)
	var calls int
	reader := previewReaderFunc(func(_ context.Context, got CurrentIntentRequest) (CurrentIntentRecord, error) {
		calls++
		if got != (CurrentIntentRequest{TenantID: "tenant", ResourceID: "resource", ActorID: "actor"}) {
			t.Fatal("scope or actor mismatch")
		}
		if calls == 1 {
			request.Candidate[0] = 'x'
		}
		return baseline, nil
	})
	svc, err := NewPreviewIntentService(reader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Preview(context.Background(), request)
	if err != nil || calls != 2 || got.BaselineRevision != 1 || got.BaselineDigest != baseline.Digest || !got.Difference.DefaultChanged || got.Difference.CandidateDefault.Egress != "gateway" {
		t.Fatalf("preview failed: %v", err)
	}
	digest := sha256.Sum256([]byte(previewCandidate))
	if got.CandidateDigest != hex.EncodeToString(digest[:]) || got.Difference.Candidate.Digest != got.CandidateDigest || got.Difference.Baseline.Digest != baseline.Digest || got.Difference.Candidate.Version != "candidate" || got.Difference.Baseline.Version != "1" {
		t.Fatal("unstable reference or mutable candidate")
	}
	baseline.Content[0] ^= 1
	if got.Difference.CandidateDefault.Egress != "gateway" {
		t.Fatal("result aliases reader input")
	}
}

func TestPreviewIntentBeforeRuleDoesNotAliasReaderContent(t *testing.T) {
	baselineJSON := `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"old-rule","order":1,"match":{"sourceGroups":[{"tenantId":"tenant","groupId":"office"}]},"action":{"kind":"route","egress":"primary"}}],"addressGroups":[{"tenantId":"tenant","id":"office","members":[{"id":"member","prefix":"192.0.2.0/24"}]}]}`
	baseline := previewRecord(baselineJSON, 1)
	svc, err := NewPreviewIntentService(previewReaderFunc(func(context.Context, CurrentIntentRequest) (CurrentIntentRecord, error) {
		return baseline, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	request := previewRequest()
	request.Candidate = []byte(previewBase)
	got, err := svc.Preview(context.Background(), request)
	if err != nil || len(got.Difference.Rules) != 1 || got.Difference.Rules[0].Before == nil {
		t.Fatalf("preview before rule missing: %v", err)
	}
	before := got.Difference.Rules[0].Before
	if before.Rule.ID != "old-rule" || before.Rule.Action.Egress != "primary" || len(before.Rule.Match.Sources) != 1 || before.Rule.Match.Sources[0].String() != "192.0.2.0/24" || len(before.AddressSources.Sources) != 1 || len(before.AddressSources.Sources[0].GroupSources) != 1 || len(before.AddressSources.Sources[0].GroupSources[0].Path) != 1 {
		t.Fatal("before rule or provenance missing")
	}
	for i := range baseline.Content {
		baseline.Content[i] = 'x'
	}
	step := before.AddressSources.Sources[0].GroupSources[0].Path[0]
	if before.Rule.ID != "old-rule" || before.Rule.Action.Egress != "primary" || before.Rule.Match.Sources[0].String() != "192.0.2.0/24" || step.GroupID != "office" || step.MemberID != "member" {
		t.Fatal("before rule or provenance aliases reader content")
	}
}

func TestPreviewIntentDeniesStaleInvalidAndUncertain(t *testing.T) {
	valid := previewRecord(previewBase, 1)
	changed := previewRecord(previewCandidate, 2)
	equalRevisionDifferentBytes := previewRecord(previewCandidate, 1)
	for _, tc := range []struct {
		name                string
		first, second       CurrentIntentRecord
		firstErr, secondErr error
		candidate           []byte
		want                error
		calls               int
	}{
		{"stale initial", changed, valid, nil, nil, nil, ErrRevisionConflict, 1},
		{"changed revision", valid, changed, nil, nil, nil, ErrRevisionConflict, 2},
		{"same revision different content", valid, equalRevisionDifferentBytes, nil, nil, nil, ErrOutcomeUnknown, 2},
		{"denied initial", CurrentIntentRecord{}, valid, ErrForbidden, nil, nil, ErrForbidden, 1},
		{"denied reauthorization", valid, CurrentIntentRecord{}, nil, ErrForbidden, nil, ErrForbidden, 2},
		{"absent initial", CurrentIntentRecord{}, valid, ErrIntentNotFound, nil, nil, ErrIntentNotFound, 1},
		{"unknown reauthorization", valid, CurrentIntentRecord{}, nil, errors.New("private"), nil, ErrOutcomeUnknown, 2},
		{"mixed denial and record", valid, valid, ErrForbidden, nil, nil, ErrOutcomeUnknown, 1},
		{"mixed denial error", CurrentIntentRecord{}, valid, errors.Join(ErrForbidden, errors.New("private")), nil, nil, ErrOutcomeUnknown, 1},
		{"invalid candidate", valid, valid, nil, nil, []byte("invalid"), ErrInvalidRequest, 1},
		{"invalid baseline", previewRecord("invalid", 1), valid, nil, nil, nil, ErrOutcomeUnknown, 1},
		{"cross tenant", func() CurrentIntentRecord { r := valid; r.TenantID = "other"; return r }(), valid, nil, nil, nil, ErrOutcomeUnknown, 1},
		{"bad digest", func() CurrentIntentRecord { r := valid; r.Digest = "bad"; return r }(), valid, nil, nil, nil, ErrOutcomeUnknown, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			svc, _ := NewPreviewIntentService(previewReaderFunc(func(context.Context, CurrentIntentRequest) (CurrentIntentRecord, error) {
				calls++
				if calls == 1 {
					return tc.first, tc.firstErr
				}
				return tc.second, tc.secondErr
			}))
			request := previewRequest()
			if tc.candidate != nil {
				request.Candidate = tc.candidate
			}
			got, err := svc.Preview(context.Background(), request)
			if !errors.Is(err, tc.want) || !reflect.DeepEqual(got, PreviewIntentResult{}) || calls != tc.calls {
				t.Fatalf("wrong failure: %v, reads %d", err, calls)
			}
		})
	}
}

func TestPreviewIntentCancelAndLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	svc, _ := NewPreviewIntentService(previewReaderFunc(func(context.Context, CurrentIntentRequest) (CurrentIntentRecord, error) {
		calls++
		cancel()
		return previewRecord(previewBase, 1), ErrForbidden
	}))
	got, err := svc.Preview(ctx, previewRequest())
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, PreviewIntentResult{}) || calls != 1 {
		t.Fatal("cancellation did not suppress result")
	}
	for _, candidate := range [][]byte{nil, make([]byte, MaxCommitIntentBytes+1)} {
		request := previewRequest()
		request.Candidate = candidate
		got, err := svc.Preview(context.Background(), request)
		if err != ErrInvalidRequest || !reflect.DeepEqual(got, PreviewIntentResult{}) || calls != 1 {
			t.Fatal("invalid candidate reached reader")
		}
	}
}

func TestPreviewIntentConcurrent(t *testing.T) {
	svc, _ := NewPreviewIntentService(previewReaderFunc(func(context.Context, CurrentIntentRequest) (CurrentIntentRecord, error) {
		return previewRecord(previewBase, 1), nil
	}))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				got, err := svc.Preview(context.Background(), previewRequest())
				if err != nil || !got.Difference.DefaultChanged {
					t.Error("concurrent preview failed")
					return
				}
			}
		}()
	}
	wg.Wait()
}
