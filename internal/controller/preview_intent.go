package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// ActorID must be bound by the caller to an authenticated identity. Candidate
// must not be concurrently modified while Preview freezes its input.
type PreviewIntentRequest struct {
	TenantID, ResourceID, ActorID string
	ExpectedRevision              uint64
	Candidate                     []byte
}

type PreviewIntentResult struct {
	BaselineRevision                uint64
	BaselineDigest, CandidateDigest string
	Difference                      compiler.ResolvedRuleDiff
}

// PreviewCurrentReader must independently authenticate its authority and
// authorize each scoped read, including the second read, with an atomic
// authorization fence. Its content must not be concurrently mutated.
type PreviewCurrentReader interface {
	Get(context.Context, CurrentIntentRequest) (CurrentIntentRecord, error)
}

type PreviewIntentService struct{ reader PreviewCurrentReader }

func NewPreviewIntentService(reader PreviewCurrentReader) (*PreviewIntentService, error) {
	if isNilCommitDependency(reader) {
		return nil, ErrServiceNotConfigured
	}
	return &PreviewIntentService{reader: reader}, nil
}

// Preview compares supported resolved rules only, not full intent semantics,
// commit permission, path safety, a native plan or installation readiness.
// Both reads must be independently authorized; success does not freeze the
// baseline after the second read. A subsequent commit still requires CAS.
func (s *PreviewIntentService) Preview(ctx context.Context, request PreviewIntentRequest) (PreviewIntentResult, error) {
	if s == nil || isNilCommitDependency(s.reader) {
		return PreviewIntentResult{}, ErrServiceNotConfigured
	}
	if ctx == nil || request.ExpectedRevision == 0 || len(request.Candidate) == 0 || len(request.Candidate) > MaxCommitIntentBytes {
		return PreviewIntentResult{}, ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ResourceID, request.ActorID} {
		if len(id) > MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return PreviewIntentResult{}, ErrInvalidRequest
		}
	}
	if err := ctx.Err(); err != nil {
		return PreviewIntentResult{}, err
	}
	candidate := append([]byte(nil), request.Candidate...)
	candidateHash := sha256.Sum256(candidate)
	candidateDigest := hex.EncodeToString(candidateHash[:])
	readRequest := CurrentIntentRequest{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID}
	read := func() (CurrentIntentRecord, error) {
		row, err := s.reader.Get(ctx, readRequest)
		if canceled := ctx.Err(); canceled != nil {
			return CurrentIntentRecord{}, canceled
		}
		if err != nil {
			if !emptyIntentRecord(row) {
				return CurrentIntentRecord{}, ErrOutcomeUnknown
			}
			for _, known := range []error{ErrForbidden, ErrIntentNotFound, ErrAuthorizationUnknown, ErrAuthorizationChanged} {
				if onlyErrorCause(err, known) {
					return CurrentIntentRecord{}, known
				}
			}
			return CurrentIntentRecord{}, ErrOutcomeUnknown
		}
		if row.TenantID != request.TenantID || row.ResourceID != request.ResourceID || row.Revision == 0 || len(row.Content) == 0 || len(row.Content) > MaxCommitIntentBytes {
			return CurrentIntentRecord{}, ErrOutcomeUnknown
		}
		content := append([]byte(nil), row.Content...)
		hash := sha256.Sum256(content)
		if row.Digest != hex.EncodeToString(hash[:]) {
			return CurrentIntentRecord{}, ErrOutcomeUnknown
		}
		row.Content = content
		return row, nil
	}
	baseline, err := read()
	if err != nil {
		return PreviewIntentResult{}, err
	}
	if baseline.Revision != request.ExpectedRevision {
		return PreviewIntentResult{}, ErrRevisionConflict
	}
	before := domain.Snapshot{Kind: domain.SnapshotIntent, Version: strconv.FormatUint(baseline.Revision, 10), Digest: baseline.Digest, Content: baseline.Content}
	after := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "candidate", Digest: candidateDigest, Content: candidate}
	// A digest-valid but malformed authority record is not a bad candidate.
	if _, err := compiler.AnalyzeIntentSnapshot(request.TenantID, before); err != nil {
		if canceled := ctx.Err(); canceled != nil {
			return PreviewIntentResult{}, canceled
		}
		return PreviewIntentResult{}, ErrOutcomeUnknown
	}
	diff, err := compiler.DiffResolvedIntent(request.TenantID, before, after)
	if ctx.Err() != nil {
		return PreviewIntentResult{}, ctx.Err()
	}
	if err != nil {
		return PreviewIntentResult{}, ErrInvalidRequest
	}
	current, err := read()
	if err != nil {
		return PreviewIntentResult{}, err
	}
	if current.Revision != baseline.Revision {
		return PreviewIntentResult{}, ErrRevisionConflict
	}
	if current.Digest != baseline.Digest || !bytes.Equal(current.Content, baseline.Content) {
		return PreviewIntentResult{}, ErrOutcomeUnknown
	}
	if err := ctx.Err(); err != nil {
		return PreviewIntentResult{}, err
	}
	return PreviewIntentResult{BaselineRevision: baseline.Revision, BaselineDigest: baseline.Digest, CandidateDigest: candidateDigest, Difference: diff}, nil
}
