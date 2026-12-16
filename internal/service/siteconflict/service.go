package siteconflict

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"
	"unicode"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/service/inventory"
)

// MaxResponseBytes bounds one response; a detail view carries both sides of
// every conflicted key of a group.
const MaxResponseBytes = 8 << 20

const (
	defaultPageSize = 50
	maxPageSize     = 200
)

// Service exposes the Manager as the console's SiteConflictService.
type Service struct {
	v1.UnimplementedSiteConflictServiceServer
	auth    inventory.Authenticator
	manager *Manager
}

// New builds the service. The manager may be a disabled one.
func New(auth inventory.Authenticator, manager *Manager) (*Service, error) {
	if nilValue(auth) || manager == nil {
		return nil, errors.New("authenticator and conflict manager are required")
	}
	return &Service{auth: auth, manager: manager}, nil
}

func nilValue(value any) bool {
	if value == nil {
		return true
	}
	if check, ok := value.(interface{ IsNil() bool }); ok {
		return check.IsNil()
	}
	return false
}

func (s *Service) principal(ctx context.Context) (string, error) {
	if s == nil || nilValue(s.auth) || s.manager == nil || ctx == nil || ctx.Err() != nil {
		return "", unavailable("SERVICE_UNAVAILABLE")
	}
	p, err := s.auth.Authenticate(ctx)
	if ctx.Err() != nil || err != nil && p != (inventory.Principal{}) {
		return "", unavailable("AUTHENTICATION_UNAVAILABLE")
	}
	if onlyCause(err, inventory.ErrUnauthenticated) || err == nil && strings.TrimSpace(p.ID) == "" {
		return "", kerrors.Unauthorized("UNAUTHENTICATED", "Authentication is required")
	}
	if err != nil || !validID(p.ID) {
		return "", unavailable("AUTHENTICATION_UNAVAILABLE")
	}
	return p.ID, nil
}

func validID(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func onlyCause(err, target error) bool {
	for err != nil {
		if errors.Is(err, target) {
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		next := unwrapper.Unwrap()
		if next == err {
			return false
		}
		err = next
	}
	return false
}

func invalid() error { return kerrors.BadRequest("INVALID_REQUEST", "The request is invalid") }

func unavailable(code string) error {
	return kerrors.New(503, code, "The service is temporarily unavailable")
}

func disabled() error {
	return kerrors.New(412, "SITE_REPLICATION_DISABLED", "Site replication is not enabled on this deployment")
}

func mapError(err error) error {
	switch {
	case errors.Is(err, ErrDisabled):
		return disabled()
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Access is denied")
	case errors.Is(err, ErrNotFound):
		return kerrors.NotFound("CONFLICT_NOT_FOUND", "The conflict is no longer open")
	case errors.Is(err, ErrConflictChanged):
		return kerrors.Conflict("CONFLICT_CHANGED", "The conflict changed; reload before deciding")
	case errors.Is(err, ErrNotRewritable):
		return kerrors.BadRequest("REWRITE_REFUSED", err.Error())
	case errors.Is(err, controller.ErrInvalidRequest):
		return invalid()
	case errors.Is(err, ErrAuditUnavailable):
		return unavailable("AUDIT_UNAVAILABLE")
	case errors.Is(err, controller.ErrAuthorizationChanged), errors.Is(err, controller.ErrAuthorizationUnknown):
		return unavailable("AUTHORIZATION_UNAVAILABLE")
	default:
		return unavailable("OUTCOME_UNKNOWN")
	}
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *Service) GetSiteReplicationStatus(ctx context.Context, in *v1.GetSiteReplicationStatusRequest) (*v1.SiteReplicationStatus, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 {
		return nil, invalid()
	}
	if _, err := s.principal(ctx); err != nil {
		return nil, err
	}
	st := s.manager.Status(ctx)
	out := &v1.SiteReplicationStatus{Enabled: st.Enabled, RecentEvents: []*v1.SiteReplicationEvent{}}
	if !st.Enabled {
		return out, nil
	}
	out.SiteId, out.PeerSiteId, out.Connected = st.Site, st.Peer, st.Connected
	out.LastContactAt, out.LastError, out.ProtocolRefused = stamp(st.LastContact), st.LastError, st.ProtocolRefused
	out.OpenConflicts, out.QueuedKeys = uint32(st.OpenConflicts), uint32(st.QueuedKeys)
	for _, e := range st.Events {
		out.RecentEvents = append(out.RecentEvents, &v1.SiteReplicationEvent{At: stamp(e.At), Kind: e.Kind, Detail: e.Detail})
	}
	return out, nil
}

func (s *Service) ListSiteConflicts(ctx context.Context, in *v1.ListSiteConflictsRequest) (*v1.ListSiteConflictsResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || in.PageSize > maxPageSize || len(in.PageToken) > 2048 {
		return nil, invalid()
	}
	actor, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	if !s.manager.Enabled() {
		return &v1.ListSiteConflictsResponse{Groups: []*v1.SiteConflictGroup{}}, nil
	}
	after := ""
	if in.PageToken != "" {
		raw, err := base64.RawURLEncoding.DecodeString(in.PageToken)
		if err != nil {
			return nil, invalid()
		}
		after = string(raw)
	}
	size := int(in.PageSize)
	if size == 0 {
		size = defaultPageSize
	}
	page, next, hidden, err := s.manager.List(ctx, actor, in.TenantId, after, size)
	if err != nil {
		return nil, mapError(err)
	}
	out := &v1.ListSiteConflictsResponse{Enabled: true, HiddenGroups: uint32(hidden), Groups: make([]*v1.SiteConflictGroup, 0, len(page))}
	if next != "" {
		out.NextPageToken = base64.RawURLEncoding.EncodeToString([]byte(next))
	}
	for _, g := range page {
		out.Groups = append(out.Groups, groupProto(g))
	}
	return out, nil
}

func (s *Service) GetSiteConflict(ctx context.Context, in *v1.GetSiteConflictRequest) (*v1.SiteConflictGroup, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.GroupId) {
		return nil, invalid()
	}
	actor, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	g, err := s.manager.Get(ctx, actor, in.TenantId, in.GroupId)
	if err != nil {
		return nil, mapError(err)
	}
	out := groupProto(g)
	for _, k := range g.Keys {
		out.Keys = append(out.Keys, &v1.SiteConflictKey{Key: k.Key, Role: k.Role, DetectedAt: stamp(k.DetectedAt),
			Local: sideProto(k.Local), Remote: sideProto(k.Remote), Rewritable: k.Rewritable})
	}
	if proto.Size(out) > MaxResponseBytes {
		return nil, unavailable("RESPONSE_UNAVAILABLE")
	}
	return out, nil
}

func (s *Service) ResolveSiteConflict(ctx context.Context, in *v1.ResolveSiteConflictRequest) (*v1.ResolveSiteConflictResponse, error) {
	if in == nil || len(in.ProtoReflect().GetUnknown()) != 0 || !validID(in.TenantId) || !validID(in.GroupId) ||
		len(in.ExpectedVersion) != 64 || len(in.RewriteContent) > 1<<20 || len(in.RewriteKey) > 1024 ||
		in.RequestId != "" && !validID(in.RequestId) {
		return nil, invalid()
	}
	var choice Choice
	switch in.Choice {
	case v1.SiteConflictChoice_SITE_CONFLICT_CHOICE_KEEP_LOCAL:
		choice = KeepLocal
	case v1.SiteConflictChoice_SITE_CONFLICT_CHOICE_ADOPT_REMOTE:
		choice = AdoptRemote
	case v1.SiteConflictChoice_SITE_CONFLICT_CHOICE_REWRITE:
		choice = Rewrite
	default:
		return nil, invalid()
	}
	if (choice == Rewrite) != (in.RewriteKey != "") || (choice != Rewrite && in.RewriteContent != "") {
		return nil, invalid()
	}
	actor, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	outcome, err := s.manager.Resolve(ctx, actor, Decision{TenantID: in.TenantId, GroupID: in.GroupId, Choice: choice,
		ExpectedVersion: in.ExpectedVersion, RewriteKey: in.RewriteKey, RewriteContent: []byte(in.RewriteContent), RequestID: in.RequestId})
	if err != nil {
		return nil, mapError(err)
	}
	return &v1.ResolveSiteConflictResponse{GroupId: outcome.GroupID, ResolvedKeys: uint32(outcome.Resolved),
		RemainingKeys: uint32(outcome.Remaining), AuditEventId: outcome.AuditEventID}, nil
}

func groupProto(g Group) *v1.SiteConflictGroup {
	return &v1.SiteConflictGroup{GroupId: g.ID, TenantId: g.TenantID, Kind: g.Kind, ResourceId: g.ResourceID,
		KeyCount: uint32(g.KeyCount), RemoteSiteId: g.RemoteSite, DetectedAt: stamp(g.DetectedAt), Version: g.Version}
}

func sideProto(s Side) *v1.SiteConflictSide {
	return &v1.SiteConflictSide{OriginSiteId: s.Origin, VersionVector: s.VV, Deleted: s.Deleted, Digest: s.Digest,
		SizeBytes: s.SizeBytes, Content: s.Content, Redacted: s.Redacted, Truncated: s.Truncated}
}
