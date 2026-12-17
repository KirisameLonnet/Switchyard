package main

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// egressHealthQuery is the console's read and directive boundary. It resolves
// the caller's authorized deployments from the same directory the rest of the
// console uses and forwards every choice to icsm-1408's signed issuer, so the
// console adds no second write path and no second signing identity.
type egressHealthQuery struct {
	authz  egressHealthAuthorizer
	reader egressHealthReader
	issuer egressDirectiveIssuer
	lister egressHealthDirectory
	now    func() time.Time
}

// egressDirectiveIssuer is the existing signed directive authority. It owns
// the key, the per-group version and the audit record.
type egressDirectiveIssuer interface {
	Issue(context.Context, etcd.EgressSwitchDirectiveRequest) (domain.SignedEgressSwitchGroupDirective, error)
}

type egressHealthAuthorizer interface {
	AuthorizeCommit(context.Context, string, string, string) (controller.CommitAuthorization, error)
}

type egressHealthReader interface {
	NodeEgressHealth(context.Context, string, string, string, string) (domain.EgressHealthNode, error)
	PinPosition(context.Context, string, string, string, string, string, string) (domain.SelectorPosition, bool)
	GroupInPlan(context.Context, string, string, string, string, string) bool
}

type egressHealthDirectory interface {
	Resources(context.Context, string, string) (domain.ConsoleAccess, error)
	DeploymentScope(context.Context, string, string) (domain.NodeRecoveryScope, bool)
}

func (q egressHealthQuery) Deployments(ctx context.Context, actor, tenant string) ([]egressHealthDeployment, error) {
	access, err := q.lister.Resources(ctx, actor, tenant)
	if err != nil {
		return nil, err
	}
	var result []egressHealthDeployment
	for _, resource := range access.Resources {
		if resource.Kind != "device-deployment" {
			continue
		}
		scope, found := q.lister.DeploymentScope(ctx, tenant, resource.ResourceID)
		if !found {
			continue
		}
		result = append(result, egressHealthDeployment{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, ResourceID: resource.ResourceID})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].NodeID != result[j].NodeID {
			return result[i].NodeID < result[j].NodeID
		}
		return result[i].NamespaceID < result[j].NamespaceID
	})
	return result, nil
}

type egressHealthDeployment struct {
	NodeID      string
	NamespaceID string
	ResourceID  string
}

// ListEgressHealth reads every authorized deployment's selectors and merged
// evidence. One unverifiable node does not hide the others; the page marks the
// view incomplete so a missing node is never read as healthy.
func (q egressHealthQuery) ListEgressHealth(ctx context.Context, actor, tenant string) (domain.EgressHealthView, error) {
	deployments, err := q.Deployments(ctx, actor, tenant)
	if err != nil {
		return domain.EgressHealthView{}, err
	}
	view := domain.EgressHealthView{TenantID: tenant, Complete: true}
	for _, deployment := range deployments {
		node, err := q.reader.NodeEgressHealth(ctx, tenant, deployment.NodeID, deployment.NamespaceID, deployment.ResourceID)
		if err != nil {
			view.Complete = false
			continue
		}
		if len(node.Namespaces) != 0 {
			view.Nodes = append(view.Nodes, node)
		}
	}
	return view, nil
}

func (q egressHealthQuery) PinEgressHealth(ctx context.Context, request controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error) {
	position, found := q.reader.PinPosition(ctx, request.TenantID, request.NodeID, request.NamespaceID, request.PlanHash,
		request.GroupID, request.EgressID)
	if !found {
		return domain.EgressSwitchGroupDirective{}, controller.ErrIntentNotFound
	}
	directive := domain.DefaultEgressSwitchDirective()
	directive.Mode = domain.EgressSwitchFixed
	pin := &domain.EgressSwitchPin{GroupID: request.GroupID, Position: position, PlanHash: request.PlanHash,
		IssuedAt: q.now()}
	return q.direct(ctx, request, directive, pin, false)
}

func (q egressHealthQuery) ReleaseEgressHealth(ctx context.Context, request controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error) {
	return q.direct(ctx, request, domain.DefaultEgressSwitchDirective(), nil, true)
}

func (q egressHealthQuery) LimitEgressHealth(ctx context.Context, request controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error) {
	if !q.reader.GroupInPlan(ctx, request.TenantID, request.NodeID, request.NamespaceID, request.PlanHash, request.GroupID) {
		return domain.EgressSwitchGroupDirective{}, controller.ErrIntentNotFound
	}
	directive := domain.EgressSwitchDirective{Mode: domain.EgressSwitchAuto, MaxSwitches: request.MaxSwitches,
		SwitchWindow: request.SwitchWindow, Cooldown: request.Cooldown}
	if request.CeilingEgressID != "" {
		// The ceiling is named by egress and resolved against the exact published
		// version; a candidate that is not in this group is refused, not guessed.
		position, found := q.reader.PinPosition(ctx, request.TenantID, request.NodeID, request.NamespaceID,
			request.PlanHash, request.GroupID, request.CeilingEgressID)
		if !found {
			return domain.EgressSwitchGroupDirective{}, controller.ErrIntentNotFound
		}
		directive.Ceiling = &position
	}
	return q.direct(ctx, request, directive, nil, true)
}

// direct authorizes the caller for the exact deployment and hands the choice
// to the existing issuer, which signs, versions and audits it.
func (q egressHealthQuery) direct(ctx context.Context, request controller.EgressDirectiveRequest,
	directive domain.EgressSwitchDirective, pin *domain.EgressSwitchPin, clear bool,
) (domain.EgressSwitchGroupDirective, error) {
	var empty domain.EgressSwitchGroupDirective
	resource := domain.EnrolledPolicyTargetResourceID(domain.NodeRecoveryScope{TenantID: request.TenantID,
		NodeID: request.NodeID, NamespaceID: request.NamespaceID})
	if resource == "" {
		return empty, controller.ErrIntentNotFound
	}
	grant, err := q.authz.AuthorizeCommit(ctx, request.ActorID, request.TenantID, resource)
	if err != nil {
		return empty, err
	}
	use := domain.AuthUseRequest{TenantID: request.TenantID, ResourceID: resource, ActorID: request.ActorID,
		Operation: controller.CommitIntentOperation}
	if _, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision); err != nil {
		return empty, controller.ErrAuthorizationUnknown
	}
	if q.issuer == nil {
		// Without the directive signing key the page is read-only.
		return empty, controller.ErrServiceNotConfigured
	}
	operation := request.RequestID
	if operation == "" {
		operation = "console-" + strconv.FormatInt(q.now().UnixNano(), 10)
	}
	signed, err := q.issuer.Issue(ctx, etcd.EgressSwitchDirectiveRequest{TenantID: request.TenantID,
		NodeID: request.NodeID, NamespaceID: request.NamespaceID, ActorID: request.ActorID, PlanHash: request.PlanHash,
		GroupID: request.GroupID, Directive: directive, Pin: pin, Clear: clear, OperationID: operation})
	if errors.Is(err, etcd.ErrEgressSwitchDirectiveConflict) {
		return empty, controller.ErrRevisionConflict
	}
	if err != nil {
		return empty, err
	}
	return signed.Directive, nil
}
