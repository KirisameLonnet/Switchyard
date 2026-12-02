package inventory

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"switchyard/internal/domain"
)

// AuthenticateNativeNode shares the exact current node identities accepted by
// signed inventory, including enrolled cert rotation and older static scopes.
func (s *ObservationService) AuthenticateNativeNode(ctx context.Context) (domain.NodeRecoveryScope, string, error) {
	if s == nil || isNil(s.auth) || ctx == nil {
		return domain.NodeRecoveryScope{}, "", status.Error(codes.Unavailable, "native node service unavailable")
	}
	principal, err := s.auth.Authenticate(ctx)
	if err != nil {
		return domain.NodeRecoveryScope{}, "", status.Error(codes.Unauthenticated, "node certificate required")
	}
	scope, _, err := s.scope(ctx, principal.ID)
	return scope, principal.ID, err
}
