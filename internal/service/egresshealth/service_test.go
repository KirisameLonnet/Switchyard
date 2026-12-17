package egresshealth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

// fakeOperations records what the service asked for and returns the view or an
// error, so a test asserts the service's boundary and nothing else.
type fakeOperations struct {
	view     domain.EgressHealthView
	err      error
	requests []controller.EgressDirectiveRequest
}

func (f *fakeOperations) ListEgressHealth(context.Context, string, string) (domain.EgressHealthView, error) {
	return f.view, f.err
}

func (f *fakeOperations) PinEgressHealth(_ context.Context, request controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error) {
	f.requests = append(f.requests, request)
	return domain.EgressSwitchGroupDirective{OperationID: "event-abc"}, f.err
}

func (f *fakeOperations) ReleaseEgressHealth(_ context.Context, request controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error) {
	f.requests = append(f.requests, request)
	return domain.EgressSwitchGroupDirective{OperationID: "event-abc"}, f.err
}

func (f *fakeOperations) LimitEgressHealth(_ context.Context, request controller.EgressDirectiveRequest) (domain.EgressSwitchGroupDirective, error) {
	f.requests = append(f.requests, request)
	return domain.EgressSwitchGroupDirective{OperationID: "event-abc"}, f.err
}

// fakeAuth authenticates one caller or fails.
type fakeAuth struct {
	id  string
	err error
}

func (f fakeAuth) Authenticate(context.Context) (inventory.Principal, error) {
	if f.err != nil {
		return inventory.Principal{}, f.err
	}
	return inventory.Principal{ID: f.id}, nil
}

const planHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type pinRequest = v1.PinEgressHealthRequest
type limitRequest = v1.LimitEgressHealthRequest
type releaseRequest = v1.ReleaseEgressHealthRequest

func v1ListRequestPtr(tenant string) *v1.ListEgressHealthRequest {
	return &v1.ListEgressHealthRequest{TenantId: tenant}
}

func newPinRequest(tenant, node, namespace, group, plan, egress string) *v1.PinEgressHealthRequest {
	return &v1.PinEgressHealthRequest{TenantId: tenant, NodeId: node, NamespaceId: namespace, GroupKey: group, PlanHash: plan, EgressId: egress}
}

func newReleaseRequest(tenant, node, namespace, group, plan string) *v1.ReleaseEgressHealthRequest {
	return &v1.ReleaseEgressHealthRequest{TenantId: tenant, NodeId: node, NamespaceId: namespace, GroupKey: group, PlanHash: plan}
}

func newLimitRequest(tenant, node, namespace, group, plan string, maxSwitches uint32, window uint64) *v1.LimitEgressHealthRequest {
	return &v1.LimitEgressHealthRequest{TenantId: tenant, NodeId: node, NamespaceId: namespace, GroupKey: group, PlanHash: plan, MaxSwitches: maxSwitches, SwitchWindowSeconds: window}
}

func v1LimitRequest(tenant, node, namespace, group, plan string, maxSwitches uint32, window, cooldown uint64) *v1.LimitEgressHealthRequest {
	return &v1.LimitEgressHealthRequest{TenantId: tenant, NodeId: node, NamespaceId: namespace, GroupKey: group, PlanHash: plan, MaxSwitches: maxSwitches, SwitchWindowSeconds: window, CooldownSeconds: cooldown}
}

func newService(t *testing.T, auth inventory.Authenticator, operations Operations) *Service {
	t.Helper()
	service, err := New(auth, operations)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestListEgressHealthRejectsUnauthenticatedCaller(t *testing.T) {
	operations := &fakeOperations{}
	service := newService(t, fakeAuth{err: inventory.ErrUnauthenticated}, operations)
	if _, err := service.ListEgressHealth(t.Context(), v1ListRequestPtr("tenant-a")); !isCode(err, 401) {
		t.Fatalf("an unauthenticated read was accepted: %v", err)
	}
}

func TestPinRequiresEveryScopeField(t *testing.T) {
	operations := &fakeOperations{}
	service := newService(t, fakeAuth{id: "operator"}, operations)
	for name, request := range map[string]*pinRequest{
		"missing tenant":    newPinRequest("", "node", "root", "0123456789abcdef", planHash, "egress"),
		"missing node":      newPinRequest("tenant-a", "", "root", "0123456789abcdef", planHash, "egress"),
		"missing namespace": newPinRequest("tenant-a", "node", "root", "", planHash, "egress"),
		"missing group":     newPinRequest("tenant-a", "node", "root", "0123456789abcdef", "", "egress"),
		"bad plan hash":     newPinRequest("tenant-a", "node", "root", "0123456789abcdef", "short", "egress"),
		"missing egress":    newPinRequest("tenant-a", "node", "root", "0123456789abcdef", planHash, ""),
	} {
		if _, err := service.PinEgressHealth(t.Context(), request); !isCode(err, 400) {
			t.Fatalf("%s was accepted: %v", name, err)
		}
	}
	if len(operations.requests) != 0 {
		t.Fatalf("an invalid request reached the operations: %+v", operations.requests)
	}
}

func TestDirectiveRecordsExactScopeAndActor(t *testing.T) {
	operations := &fakeOperations{}
	service := newService(t, fakeAuth{id: "operator"}, operations)
	request := newPinRequest("tenant-a", "node-1", "root", "0123456789abcdef", planHash, "egress-1")
	request.RequestId = "req-1"
	if _, err := service.PinEgressHealth(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if len(operations.requests) != 1 {
		t.Fatalf("expected one directive request: %+v", operations.requests)
	}
	stored := operations.requests[0]
	if stored.TenantID != "tenant-a" || stored.NodeID != "node-1" || stored.NamespaceID != "root" ||
		stored.GroupID != "0123456789abcdef" || stored.PlanHash != planHash || stored.EgressID != "egress-1" ||
		stored.ActorID != "operator" || stored.RequestID != "req-1" {
		t.Fatalf("directive scope was not exact: %+v", stored)
	}
}

func TestLimitCarriesBoundedWindow(t *testing.T) {
	operations := &fakeOperations{}
	service := newService(t, fakeAuth{id: "operator"}, operations)
	request := v1LimitRequest("tenant-a", "node-1", "root", "0123456789abcdef", planHash, 4, 600, 0)
	if _, err := service.LimitEgressHealth(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if len(operations.requests) != 1 || operations.requests[0].MaxSwitches != 4 ||
		operations.requests[0].SwitchWindow != 600*time.Second {
		t.Fatalf("limit was not carried: %+v", operations.requests)
	}
}

func TestLimitRejectsOutOfRangeWindow(t *testing.T) {
	operations := &fakeOperations{}
	service := newService(t, fakeAuth{id: "operator"}, operations)
	for name, request := range map[string]*limitRequest{
		"zero switches": newLimitRequest("tenant-a", "node-1", "root", "0123456789abcdef", planHash, 0, 600),
		"zero window":   newLimitRequest("tenant-a", "node-1", "root", "0123456789abcdef", planHash, 4, 0),
	} {
		if _, err := service.LimitEgressHealth(t.Context(), request); !isCode(err, 400) {
			t.Fatalf("%s was accepted: %v", name, err)
		}
	}
}

func TestDirectiveErrorIsMappedToPermissionDenied(t *testing.T) {
	operations := &fakeOperations{err: controller.ErrForbidden}
	service := newService(t, fakeAuth{id: "operator"}, operations)
	request := newReleaseRequest("tenant-a", "node-1", "root", "0123456789abcdef", planHash)
	if _, err := service.ReleaseEgressHealth(t.Context(), request); !isCode(err, 403) {
		t.Fatalf("a forbidden directive was not refused: %v", err)
	}
}

func TestHealthViewCarriesOperatorLabelsNotInternalTitles(t *testing.T) {
	// The group and egress identities are request keys, not labels. The service
	// must never synthesize a title from them; when the node has no operator
	// name the title stays empty and the page supplies its own wording.
	group := domain.EgressHealthGroup{GroupID: "0123456789abcdef", Title: "宿舍出口", PlanHash: planHash,
		Effective: "egress-1", Mode: domain.EgressSwitchAuto, Egresses: []domain.EgressHealthEgress{{EgressID: "egress-1", Alias: "宿舍主出口", Phase: domain.EgressHealthHealthy}}}
	operations := &fakeOperations{view: domain.EgressHealthView{TenantID: "tenant-a", Complete: true,
		Nodes: []domain.EgressHealthNode{{NodeID: "node-1", Alias: "宿舍路由器", Namespaces: []domain.EgressHealthNamespace{{NamespaceID: "root", Groups: []domain.EgressHealthGroup{group}}}}}}}
	service := newService(t, fakeAuth{id: "operator"}, operations)
	response, err := service.ListEgressHealth(t.Context(), v1ListRequestPtr("tenant-a"))
	if err != nil {
		t.Fatal(err)
	}
	groupResponse := response.Nodes[0].Namespaces[0].Groups[0]
	if groupResponse.Title != "宿舍出口" {
		t.Fatalf("the group title was not the operator name: %q", groupResponse.Title)
	}
	if groupResponse.Egresses[0].Alias != "宿舍主出口" {
		t.Fatalf("the egress label was not the operator name: %q", groupResponse.Egresses[0].Alias)
	}
	// An unlabelled group stays unlabelled; the service never invents a name
	// from the selector identity.
	unlabelled := domain.EgressHealthGroup{GroupID: "fedcba9876543210", PlanHash: planHash, Egresses: []domain.EgressHealthEgress{{EgressID: "egress-2"}}}
	operations.view = domain.EgressHealthView{TenantID: "tenant-a", Complete: true, Nodes: []domain.EgressHealthNode{{NodeID: "node-1",
		Namespaces: []domain.EgressHealthNamespace{{NamespaceID: "root", Groups: []domain.EgressHealthGroup{unlabelled}}}}}}
	response, err = service.ListEgressHealth(t.Context(), v1ListRequestPtr("tenant-a"))
	if err != nil {
		t.Fatal(err)
	}
	title := response.Nodes[0].Namespaces[0].Groups[0].Title
	if title != "" || strings.Contains(title, unlabelled.GroupID) {
		t.Fatalf("an unlabelled group invented a title: %q", title)
	}
}

func isCode(err error, code int) bool {
	var kerr interface{ GetCode() int32 }
	return errors.As(err, &kerr) && int(kerr.GetCode()) == code
}

func TestLimitCarriesTheCeilingAndRejectsAMalformedOne(t *testing.T) {
	operations := &fakeOperations{}
	service := newService(t, fakeAuth{id: "operator"}, operations)
	request := v1LimitRequest("tenant-a", "node-1", "root", "0123456789abcdef", planHash, 4, 600, 0)
	request.CeilingEgressId = "egress-b"
	if _, err := service.LimitEgressHealth(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if len(operations.requests) != 1 || operations.requests[0].CeilingEgressID != "egress-b" {
		t.Fatalf("ceiling was not carried: %+v", operations.requests)
	}
	request.CeilingEgressId = " bad\n"
	if _, err := service.LimitEgressHealth(t.Context(), request); !isCode(err, 400) {
		t.Fatalf("malformed ceiling accepted: %v", err)
	}
}
