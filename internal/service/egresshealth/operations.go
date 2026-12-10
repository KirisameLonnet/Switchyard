package egresshealth

import (
	"context"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// Operations is the console's read and directive boundary. The implementation
// resolves the caller's authorized deployments from the same directory the rest
// of the console uses, so a revoked grant removes a node from the next read.
type Operations interface {
	ListEgressHealth(context.Context, string, string) (domain.EgressHealthView, error)
	PinEgressHealth(context.Context, controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error)
	ReleaseEgressHealth(context.Context, controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error)
	LimitEgressHealth(context.Context, controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error)
}
