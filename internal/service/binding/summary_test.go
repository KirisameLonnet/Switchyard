package binding

import (
	"context"
	"strings"
	"testing"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/service/inventory"
)

type summaryOperations struct{ testOperations }

func (o *summaryOperations) GetRoleBinding(ctx context.Context, in controller.RoleBindingReadRequest) (controller.RoleBindingRecord, error) {
	if in.Subject.SubjectID == "denied" {
		return controller.RoleBindingRecord{}, controller.ErrForbidden
	}
	if in.Subject.SubjectID == "missing" {
		return controller.RoleBindingRecord{}, controller.ErrIntentNotFound
	}
	record, err := o.testOperations.GetRoleBinding(ctx, in)
	if in.Subject.SubjectID == "committed" {
		record.Revision = 2
		record.Digest = strings.Repeat("a", 64)
		record.WorkID = "work-" + strings.Repeat("b", 64)
	}
	return record, err
}

type deniedWork struct{ calls int }

type summaryAuth struct{ calls int }

func (a *summaryAuth) Authenticate(context.Context) (inventory.Principal, error) {
	a.calls++
	if a.calls != 1 {
		return inventory.Principal{}, kerrors.ServiceUnavailable("SESSION_HELD", "session is already held")
	}
	return inventory.Principal{ID: "session-principal"}, nil
}

func (w *deniedWork) GetCommitWorkForActor(context.Context, string, *v1.GetCommitWorkRequest) (*v1.GetCommitWorkResponse, error) {
	w.calls++
	return nil, kerrors.Forbidden("DENIED", "denied")
}
func TestSummaryKeepsUnboundDeniedAndWorkPermissionSeparate(t *testing.T) {
	ops, work := &summaryOperations{}, &deniedWork{}
	auth := &summaryAuth{}
	s, _ := New(auth, ops, work)
	in := &v1.BatchGetRoleBindingsRequest{}
	for _, id := range []string{"unbound", "denied", "missing", "committed"} {
		in.Subjects = append(in.Subjects, &v1.RoleBindingSubject{TenantId: "tenant", NodeId: "node", IngressPointId: "point", SubjectId: id})
	}
	out, err := s.batchGet(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Items) != 4 || out.Items[0].Current == nil || out.Items[0].Current.Revision != 0 || out.Items[0].State != v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_AVAILABLE {
		t.Fatal("registered unbound role lost")
	}
	if out.Items[1].Current != nil || out.Items[1].State != v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_FORBIDDEN || out.Items[2].State != v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_NOT_FOUND {
		t.Fatal("denial/absence became unbound")
	}
	if out.Items[3].Current.Revision != 2 || out.Items[3].Work != nil || out.Items[3].WorkState != v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_FORBIDDEN || work.calls != 1 {
		t.Fatal("binding read borrowed Work permission")
	}
	if ops.actor != "session-principal" {
		t.Fatal("actor not taken from session")
	}
	if auth.calls != 1 {
		t.Fatal("batch acquired more than one session hold")
	}
	in.Subjects[1].TenantId = "other"
	if _, err := s.batchGet(context.Background(), in); !kerrors.IsBadRequest(err) {
		t.Fatal("cross-tenant batch accepted")
	}
	in.Subjects[1] = in.Subjects[0]
	if _, err := s.batchGet(context.Background(), in); !kerrors.IsBadRequest(err) {
		t.Fatal("duplicate role accepted")
	}
}
