package inventory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	v1 "switchyard/api/switchyard/v1"
)

type authenticateFunc func(context.Context) (Principal, error)

func (f authenticateFunc) Authenticate(ctx context.Context) (Principal, error) { return f(ctx) }

type authorizeFunc func(context.Context, Principal, string, string) (ReadDecision, error)

func (f authorizeFunc) AuthorizeRead(ctx context.Context, p Principal, tenant, subject string) (ReadDecision, error) {
	return f(ctx, p, tenant, subject)
}

type readFunc func(context.Context, string, string) (*SubjectRecord, error)

func (f readFunc) GetSubject(ctx context.Context, tenant, subject string) (*SubjectRecord, error) {
	return f(ctx, tenant, subject)
}

type dependencies struct {
	calls        []string
	principal    Principal
	authErr      error
	decision     ReadDecision
	authorizeErr error
	row          *SubjectRecord
	readErr      error
}

func fixture(t *testing.T) (*Service, *dependencies) {
	t.Helper()
	d := &dependencies{
		principal: Principal{ID: "actor"}, decision: ReadAllow,
		row: &SubjectRecord{TenantID: "tenant", NodeID: "node", IngressPointID: "point", SubjectID: "subject", State: Unmanaged},
	}
	service, err := New(
		authenticateFunc(func(context.Context) (Principal, error) {
			d.calls = append(d.calls, "auth")
			return d.principal, d.authErr
		}),
		authorizeFunc(func(_ context.Context, p Principal, tenant, subject string) (ReadDecision, error) {
			d.calls = append(d.calls, "authorize")
			if p.ID != "actor" || tenant != "tenant" || subject != "subject" {
				t.Errorf("unexpected authorization inputs %q %q %q", p.ID, tenant, subject)
			}
			return d.decision, d.authorizeErr
		}),
		readFunc(func(_ context.Context, tenant, subject string) (*SubjectRecord, error) {
			d.calls = append(d.calls, "read")
			if tenant != "tenant" || subject != "subject" {
				t.Errorf("unexpected read scope %q %q", tenant, subject)
			}
			return d.row, d.readErr
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return service, d
}

func request() *v1.GetIngressSubjectRequest {
	return &v1.GetIngressSubjectRequest{TenantId: "tenant", SubjectId: "subject"}
}

func TestNewRequiresAllDependencies(t *testing.T) {
	auth := authenticateFunc(func(context.Context) (Principal, error) { return Principal{}, nil })
	authorize := authorizeFunc(func(context.Context, Principal, string, string) (ReadDecision, error) { return ReadDeny, nil })
	reader := readFunc(func(context.Context, string, string) (*SubjectRecord, error) { return nil, nil })
	var typedNil authenticateFunc
	for _, tc := range []struct {
		a Authenticator
		z Authorizer
		r SubjectReader
	}{{nil, authorize, reader}, {typedNil, authorize, reader}, {auth, nil, reader}, {auth, authorize, nil}} {
		if service, err := New(tc.a, tc.z, tc.r); err == nil || service != nil {
			t.Fatalf("missing dependency accepted: %#v, %v", service, err)
		}
	}
	var nilService *Service
	for _, service := range []*Service{nilService, {}} {
		got, err := service.getIngressSubject(context.Background(), request())
		if err == nil || got != nil || kerrors.FromError(err).Reason != "INVENTORY_NOT_CONFIGURED" {
			t.Fatalf("unconfigured service must fail closed: %#v, %v", got, err)
		}
	}
}

func TestGetSubjectFailsClosedBeforeRead(t *testing.T) {
	secret := errors.New("sensitive upstream detail")
	for _, tc := range []struct {
		name       string
		change     func(*dependencies, *v1.GetIngressSubjectRequest)
		wantCode   int32
		wantReason string
		wantCalls  string
	}{
		{"missing tenant", func(_ *dependencies, r *v1.GetIngressSubjectRequest) { r.TenantId = " " }, 400, "INVALID_REQUEST", ""},
		{"missing subject", func(_ *dependencies, r *v1.GetIngressSubjectRequest) { r.SubjectId = "" }, 400, "INVALID_REQUEST", ""},
		{"unknown request field", func(_ *dependencies, r *v1.GetIngressSubjectRequest) {
			r.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
		}, 400, "INVALID_REQUEST", ""},
		{"unauthenticated", func(d *dependencies, _ *v1.GetIngressSubjectRequest) { d.authErr = ErrUnauthenticated }, 401, "UNAUTHENTICATED", "auth"},
		{"wrapped unauthenticated", func(d *dependencies, _ *v1.GetIngressSubjectRequest) {
			d.authErr = fmt.Errorf("wrapped: %w", ErrUnauthenticated)
		}, 401, "UNAUTHENTICATED", "auth"},
		{"unauthenticated plus failure", func(d *dependencies, _ *v1.GetIngressSubjectRequest) {
			d.authErr = errors.Join(ErrUnauthenticated, secret)
		}, 503, "AUTHENTICATION_UNAVAILABLE", "auth"},
		{"empty principal", func(d *dependencies, _ *v1.GetIngressSubjectRequest) { d.principal.ID = "" }, 401, "UNAUTHENTICATED", "auth"},
		{"authenticator unavailable", func(d *dependencies, _ *v1.GetIngressSubjectRequest) { d.authErr = secret }, 503, "AUTHENTICATION_UNAVAILABLE", "auth"},
		{"permission denied", func(d *dependencies, _ *v1.GetIngressSubjectRequest) { d.decision = ReadDeny }, 403, "PERMISSION_DENIED", "auth,authorize"},
		{"unknown authorization", func(d *dependencies, _ *v1.GetIngressSubjectRequest) { d.decision = ReadUnknown }, 503, "AUTHORIZATION_UNAVAILABLE", "auth,authorize"},
		{"unexpected authorization", func(d *dependencies, _ *v1.GetIngressSubjectRequest) { d.decision = "future" }, 503, "AUTHORIZATION_UNAVAILABLE", "auth,authorize"},
		{"authorization failure", func(d *dependencies, _ *v1.GetIngressSubjectRequest) { d.authorizeErr = secret }, 503, "AUTHORIZATION_UNAVAILABLE", "auth,authorize"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, d := fixture(t)
			req := request()
			tc.change(d, req)
			got, err := service.getIngressSubject(context.Background(), req)
			if err == nil || got != nil {
				t.Fatalf("expected rejection: %#v, %v", got, err)
			}
			status := kerrors.FromError(err)
			if status.Code != tc.wantCode || status.Reason != tc.wantReason || strings.Join(d.calls, ",") != tc.wantCalls || strings.Contains(err.Error(), secret.Error()) {
				t.Fatalf("got error %#v calls %#v", status, d.calls)
			}
		})
	}
}

func TestGetSubjectChecksReaderScopeAndState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*dependencies)
		wantCode   int32
		wantReason string
	}{
		{"not found", func(d *dependencies) { d.readErr = fmt.Errorf("wrapped: %w", ErrSubjectNotFound) }, 404, "SUBJECT_NOT_FOUND"},
		{"not found plus failure", func(d *dependencies) {
			d.readErr = errors.Join(ErrSubjectNotFound, errors.New("sensitive storage detail"))
		}, 503, "INVENTORY_UNAVAILABLE"},
		{"storage unavailable", func(d *dependencies) { d.readErr = errors.New("sensitive storage detail") }, 503, "INVENTORY_UNAVAILABLE"},
		{"nil row", func(d *dependencies) { d.row = nil }, 500, "INVENTORY_INCONSISTENT"},
		{"other tenant", func(d *dependencies) { d.row.TenantID = "private-tenant" }, 500, "INVENTORY_INCONSISTENT"},
		{"other subject", func(d *dependencies) { d.row.SubjectID = "private-subject" }, 500, "INVENTORY_INCONSISTENT"},
		{"missing node", func(d *dependencies) { d.row.NodeID = " " }, 500, "INVENTORY_INCONSISTENT"},
		{"missing point", func(d *dependencies) { d.row.IngressPointID = "" }, 500, "INVENTORY_INCONSISTENT"},
		{"unknown state", func(d *dependencies) { d.row.State = "future" }, 500, "INVENTORY_INCONSISTENT"},
		{"missing state", func(d *dependencies) { d.row.State = "" }, 500, "INVENTORY_INCONSISTENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, d := fixture(t)
			secretAlias := "private-alias"
			d.row.Alias = &secretAlias
			tc.change(d)
			got, err := service.getIngressSubject(context.Background(), request())
			if err == nil || got != nil {
				t.Fatalf("expected error: %#v, %v", got, err)
			}
			status := kerrors.FromError(err)
			if status.Code != tc.wantCode || status.Reason != tc.wantReason || strings.Join(d.calls, ",") != "auth,authorize,read" || strings.Contains(err.Error(), "private-") || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("got error %#v calls %#v", status, d.calls)
			}
		})
	}
}

func TestGetSubjectPreservesManagementAndAliasPresence(t *testing.T) {
	for _, state := range []struct {
		input ManagementState
		want  v1.ManagementState
	}{{Unmanaged, v1.ManagementState_MANAGEMENT_STATE_UNMANAGED}, {Managed, v1.ManagementState_MANAGEMENT_STATE_MANAGED}} {
		for _, present := range []bool{false, true} {
			service, d := fixture(t)
			d.row.State = state.input
			emptyAlias := ""
			if present {
				d.row.Alias = &emptyAlias
			}
			got, err := service.getIngressSubject(context.Background(), request())
			if err != nil || got.GetSubject().GetManagementState() != state.want || (got.GetSubject().Alias != nil) != present {
				t.Fatalf("got %#v, %v", got, err)
			}
			if present {
				*got.Subject.Alias = "changed"
				if *d.row.Alias != "" {
					t.Fatal("response alias mutated reader-owned snapshot")
				}
			}
		}
	}
}

func TestGetSubjectCancellationCannotReturnData(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	service, err := New(
		authenticateFunc(func(context.Context) (Principal, error) { return Principal{ID: "actor"}, nil }),
		authorizeFunc(func(context.Context, Principal, string, string) (ReadDecision, error) { return ReadAllow, nil }),
		readFunc(func(context.Context, string, string) (*SubjectRecord, error) {
			cancel()
			return &SubjectRecord{TenantID: "tenant", NodeID: "node", IngressPointID: "point", SubjectID: "subject", State: Managed}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.getIngressSubject(ctx, request())
	if err == nil || got != nil || kerrors.FromError(err).Reason != "REQUEST_CANCELLED" {
		t.Fatalf("cancelled read returned data: %#v, %v", got, err)
	}
}
