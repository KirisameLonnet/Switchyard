package dnsrulesource

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/rulesource"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type Authorizer interface {
	controller.Authorizer
	controller.IntentReadAuthorizer
}

type Store interface {
	LookupDNSRuleSources(context.Context, domain.DNSRuleSourceScope, domain.AuthFencePreconditions, *uint64) (domain.DNSRuleSourceSnapshot, error)
	StageDNSRuleSource(context.Context, domain.DNSRuleSourcePending, domain.AuthFencePreconditions, time.Time) (domain.DNSRuleSourceSnapshot, error)
	SaveDNSRuleSource(context.Context, domain.DNSRuleSourceScope, string, domain.AuthFencePreconditions, uint64, string, time.Time) (domain.DNSRuleSourceSnapshot, error)
}

// SigningKey returns the optional public key registered for this exact source.
// Clients cannot introduce a trusted signer through the preview request.
type SigningKey func(domain.DNSRuleSourceScope, string) ed25519.PublicKey

type Service struct {
	v1.UnimplementedDnsRuleSourceServiceServer
	auth       inventory.Authenticator
	authorize  Authorizer
	store      Store
	fetcher    *rulesource.HTTPSFetcher
	signingKey SigningKey
	previews   chan struct{}
}

func New(auth inventory.Authenticator, authorize Authorizer, store Store, fetcher *rulesource.HTTPSFetcher, signingKey SigningKey) (*Service, error) {
	if auth == nil || authorize == nil || store == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	return &Service{auth: auth, authorize: authorize, store: store, fetcher: fetcher, signingKey: signingKey, previews: make(chan struct{}, 8)}, nil
}

func (s *Service) authorizeScope(ctx context.Context, scope domain.DNSRuleSourceScope, write bool) (string, domain.AuthFencePreconditions, error) {
	var empty domain.AuthFencePreconditions
	if !compiler.ValidDNSRuleSourceScope(scope) {
		return "", empty, invalid()
	}
	actor, err := s.authenticateActor(ctx)
	if err != nil {
		return "", empty, err
	}
	resource := scope.ResourceID()
	read, err := s.authorize.AuthorizeIntentRead(ctx, actor, scope.TenantID, resource)
	if err != nil {
		return "", empty, sourceError(err)
	}
	use := domain.AuthUseRequest{TenantID: scope.TenantID, ResourceID: resource, ActorID: actor, Operation: controller.IntentReadOperation}
	fence, err := controller.AuthorizeFenceUse(read.Fence, read.Epoch, use, read.Decision)
	if err != nil {
		return "", empty, sourceError(err)
	}
	if !write {
		return actor, fence, nil
	}
	grant, err := s.authorize.AuthorizeCommit(ctx, actor, scope.TenantID, resource)
	if err != nil {
		return "", empty, sourceError(err)
	}
	use.Operation = controller.CommitIntentOperation
	writeFence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
	if err != nil {
		return "", empty, sourceError(err)
	}
	if writeFence != fence {
		return "", empty, sourceError(controller.ErrAuthorizationChanged)
	}
	return actor, writeFence, nil
}

func (s *Service) authenticateActor(ctx context.Context) (string, error) {
	principal, err := s.auth.Authenticate(ctx)
	if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && principal.ID == "" {
		return "", kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil {
		return "", kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "Authentication is unavailable")
	}
	return principal.ID, nil
}

func (s *Service) GetDnsRuleSources(ctx context.Context, in *v1.GetDnsRuleSourcesRequest) (*v1.DnsRuleSourceSnapshot, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, invalid()
	}
	scope := domain.DNSRuleSourceScope{TenantID: in.TenantId, LibraryID: in.LibraryId}
	_, fence, err := s.authorizeScope(ctx, scope, false)
	if err != nil {
		return nil, err
	}
	snapshot, err := s.store.LookupDNSRuleSources(ctx, scope, fence, in.Generation)
	if err != nil {
		return nil, sourceError(err)
	}
	return s.snapshotView(snapshot), nil
}

func (s *Service) PreviewDnsRuleSource(ctx context.Context, in *v1.PreviewDnsRuleSourceRequest) (*v1.DnsRuleSourcePreview, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || in.ExpectedGeneration == nil || in.Input == nil ||
		in.ExpectedSha256 != nil && !compiler.ValidDNSRuleSourceToken(in.GetExpectedSha256()) || in.Signature != nil && len(in.Signature) != ed25519.SignatureSize {
		return nil, invalid()
	}
	scope := domain.DNSRuleSourceScope{TenantID: in.TenantId, LibraryID: in.LibraryId}
	actor, fence, err := s.authorizeScope(ctx, scope, true)
	if err != nil {
		return nil, err
	}
	select {
	case s.previews <- struct{}{}:
		defer func() { <-s.previews }()
	default:
		return nil, kerrors.New(429, "DNS_SOURCE_BUSY", "Source preview capacity is busy")
	}
	source, err := s.importSource(ctx, scope, in)
	if err != nil {
		return nil, sourceError(err)
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, sourceError(controller.ErrOutcomeUnknown)
	}
	now := time.Now().UTC()
	pending := domain.DNSRuleSourcePending{Scope: scope, Actor: actor, AuthorizationFence: fence, BaseGeneration: in.GetExpectedGeneration(), Token: hex.EncodeToString(token[:]),
		ExpiresAt: now.Add(compiler.DNSRuleSourcePreviewLifetime), Entry: source}
	prior, err := s.store.StageDNSRuleSource(ctx, pending, fence, now)
	if err != nil {
		return nil, sourceError(err)
	}
	return previewView(pending, compiler.DiffDNSRuleSource(prior, source)), nil
}

func (s *Service) importSource(ctx context.Context, scope domain.DNSRuleSourceScope, in *v1.PreviewDnsRuleSourceRequest) (domain.DNSRuleSourceEntry, error) {
	var entry domain.DNSRuleSourceEntry
	read := rulesource.DNSImport{TenantID: in.TenantId, Pin: domain.DNSDomainSourcePin{SourceID: in.SourceId, Format: in.Format,
		UpstreamVersion: in.UpstreamVersion, UpstreamDigest: in.GetExpectedSha256()}, Signature: in.Signature}
	if s.signingKey != nil {
		read.Signer = s.signingKey(scope, in.SourceId)
	}
	var err error
	switch input := in.GetInput().(type) {
	case *v1.PreviewDnsRuleSourceRequest_Upload:
		if input == nil {
			return entry, compiler.ErrDNSRuleSourceInvalid
		}
		entry.DNSDomainSource, err = read.Decode(bytes.NewReader(input.Upload))
	case *v1.PreviewDnsRuleSourceRequest_Url:
		if input == nil || s.fetcher == nil {
			return entry, rulesource.ErrSourceOrigin
		}
		entry.DNSDomainSource, err = s.fetcher.FetchDNS(ctx, input.Url, read)
		if err == nil {
			u, parseErr := url.Parse(input.Url)
			if parseErr != nil {
				return entry, rulesource.ErrSourceOrigin
			}
			entry.HTTPSHost, err = compiler.NormalizeDNSName(u.Hostname())
		}
	default:
		return entry, compiler.ErrDNSRuleSourceInvalid
	}
	if err != nil {
		if errors.Is(err, rulesource.ErrInvalidSourceSignature) || errors.Is(err, rulesource.ErrSourceOrigin) || errors.Is(err, rulesource.ErrSourceFetch) {
			return domain.DNSRuleSourceEntry{}, err
		}
		return domain.DNSRuleSourceEntry{}, compiler.ErrDNSRuleSourceInvalid
	}
	entry.SignatureVerified = len(read.Signer) == ed25519.PublicKeySize
	return entry, nil
}

func (s *Service) SaveDnsRuleSource(ctx context.Context, in *v1.SaveDnsRuleSourceRequest) (*v1.DnsRuleSourceSnapshot, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || in.ExpectedGeneration == nil || !compiler.ValidDNSRuleSourceToken(in.PreviewToken) {
		return nil, invalid()
	}
	scope := domain.DNSRuleSourceScope{TenantID: in.TenantId, LibraryID: in.LibraryId}
	actor, fence, err := s.authorizeScope(ctx, scope, true)
	if err != nil {
		return nil, err
	}
	snapshot, err := s.store.SaveDNSRuleSource(ctx, scope, actor, fence, in.GetExpectedGeneration(), in.PreviewToken, time.Now().UTC())
	if err != nil {
		return nil, sourceError(err)
	}
	return s.snapshotView(snapshot), nil
}

func (s *Service) snapshotView(snapshot domain.DNSRuleSourceSnapshot) *v1.DnsRuleSourceSnapshot {
	view := &v1.DnsRuleSourceSnapshot{Generation: snapshot.Generation, HttpsImportAvailable: s.fetcher != nil}
	if !snapshot.SavedAt.IsZero() {
		view.SavedAt = snapshot.SavedAt.Format(time.RFC3339Nano)
	}
	for _, source := range snapshot.Sources {
		view.Sources = append(view.Sources, summaryView(source))
	}
	return view
}

func summaryView(entry domain.DNSRuleSourceEntry) *v1.DnsRuleSourceSummary {
	return &v1.DnsRuleSourceSummary{SourceId: entry.Pin.SourceID, Format: entry.Pin.Format, UpstreamVersion: entry.Pin.UpstreamVersion,
		Sha256: entry.Pin.UpstreamDigest, Included: uint32(len(entry.Include)), Excluded: uint32(len(entry.Exclude)), HttpsHost: entry.HTTPSHost,
		SignatureVerified: entry.SignatureVerified}
}

func previewView(pending domain.DNSRuleSourcePending, difference domain.DNSRuleSourceDifference) *v1.DnsRuleSourcePreview {
	view := &v1.DnsRuleSourcePreview{BaseGeneration: pending.BaseGeneration, PreviewToken: pending.Token, ExpiresAt: pending.ExpiresAt.Format(time.RFC3339Nano),
		After: summaryView(pending.Entry), Added: uint32(difference.Added), Removed: uint32(difference.Removed),
		AddedExamples: patternViews(difference.AddedExamples), RemovedExamples: patternViews(difference.RemovedExamples)}
	if difference.Before != nil {
		view.Before = summaryView(*difference.Before)
	}
	return view
}

func patternViews(changes []domain.DNSRuleSourceChange) []*v1.DnsRuleSourcePattern {
	result := make([]*v1.DnsRuleSourcePattern, 0, len(changes))
	for _, change := range changes {
		result = append(result, &v1.DnsRuleSourcePattern{Kind: string(change.Kind), Name: change.Name, Excluded: change.Excluded})
	}
	return result
}

func invalid() error {
	return kerrors.BadRequest("DNS_SOURCE_INVALID", "Invalid DNS rule source request")
}

func sourceError(err error) error {
	switch {
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("FORBIDDEN", "Source access is forbidden")
	case errors.Is(err, controller.ErrAuthorizationChanged):
		return kerrors.Conflict("AUTHORIZATION_CHANGED", "Source authorization changed")
	case errors.Is(err, controller.ErrPlanConflict):
		return kerrors.Conflict("DNS_SOURCE_PREVIEW_CHANGED", "Source generation or preview changed")
	case errors.Is(err, domain.ErrObjectLibraryArchived):
		return kerrors.Conflict("OBJECT_LIBRARY_ARCHIVED", "The object library is archived")
	case errors.Is(err, controller.ErrIntentNotFound):
		return kerrors.NotFound("DNS_SOURCE_GENERATION_NOT_FOUND", "Source generation not found")
	case errors.Is(err, rulesource.ErrSourceOrigin):
		return kerrors.BadRequest("DNS_SOURCE_ORIGIN_UNAVAILABLE", "This source URL is outside the configured HTTPS origins")
	case errors.Is(err, rulesource.ErrInvalidSourceSignature):
		return kerrors.BadRequest("DNS_SOURCE_SIGNATURE_INVALID", "Source signature could not be verified")
	case errors.Is(err, rulesource.ErrSourceFetch):
		return kerrors.New(502, "DNS_SOURCE_FETCH_FAILED", "Source download failed")
	case errors.Is(err, controller.ErrInvalidRequest), errors.Is(err, compiler.ErrDNSRuleSourceInvalid):
		return invalid()
	default:
		return kerrors.ServiceUnavailable("OUTCOME_UNKNOWN", "Rule source service is unavailable")
	}
}
