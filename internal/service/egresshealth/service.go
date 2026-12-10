package egresshealth

import (
	"context"
	"errors"
	"strings"
	"unicode"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/service/inventory"
)

// Service exposes the node-local egress selection as a console view and
// forwards operator choices as signed directives. It never writes intent: every
// write is a directive the node applies locally and that expires with the
// published version.
type Service struct {
	v1.UnimplementedEgressHealthServiceServer
	auth       inventory.Authenticator
	operations Operations
}

func New(auth inventory.Authenticator, operations Operations) (*Service, error) {
	if nilValue(auth) || nilValue(operations) {
		return nil, errors.New("authenticator and egress health operations are required")
	}
	return &Service{auth: auth, operations: operations}, nil
}

func (s *Service) principal(ctx context.Context) (string, error) {
	if s == nil || nilValue(s.auth) || nilValue(s.operations) || ctx == nil || ctx.Err() != nil {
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

func nilValue(value any) bool {
	if value == nil {
		return true
	}
	if check, ok := value.(interface{ IsNil() bool }); ok {
		return check.IsNil()
	}
	return false
}

func invalid() error {
	return kerrors.BadRequest("INVALID_REQUEST", "The request is invalid")
}

func unavailable(code string) error {
	return kerrors.New(503, code, "The service is temporarily unavailable")
}
