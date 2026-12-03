package binding

import (
	"context"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

// Each row is independently authorized. A denied or unknown row never
// masquerades as revision zero, and Work permission is checked separately.
func (s *Service) batchGet(ctx context.Context, in *v1.BatchGetRoleBindingsRequest) (*v1.BatchGetRoleBindingsResponse, error) {
	if in == nil || !knownMessage(in.ProtoReflect()) || len(in.Subjects) == 0 || len(in.Subjects) > 20 {
		return nil, invalid()
	}
	seen := map[domain.RoleBindingSubject]bool{}
	for _, item := range in.Subjects {
		if item == nil {
			return nil, invalid()
		}
		subject := domain.RoleBindingSubject{TenantID: item.TenantId, NodeID: item.NodeId, IngressPointID: item.IngressPointId, SubjectID: item.SubjectId}
		if !subject.Valid() || seen[subject] || item.TenantId != in.Subjects[0].TenantId || item.NodeId != in.Subjects[0].NodeId {
			return nil, invalid()
		}
		seen[subject] = true
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return nil, unavailable("SUMMARY_UNAVAILABLE")
	}
	defer func() { <-s.slots }()
	var readDevice DeviceSummaryReader
	if in.IncludeDevicePolicy && s.device != nil {
		readDevice = s.device()
	}
	out := &v1.BatchGetRoleBindingsResponse{Items: make([]*v1.RoleBindingSummary, 0, len(in.Subjects))}
	for _, subject := range in.Subjects {
		scoped := domain.RoleBindingSubject{TenantID: subject.TenantId, NodeID: subject.NodeId, IngressPointID: subject.IngressPointId, SubjectID: subject.SubjectId}
		item := &v1.RoleBindingSummary{Subject: proto.Clone(subject).(*v1.RoleBindingSubject)}
		if readDevice != nil {
			device, err := readDevice(ctx, principal.ID, scoped)
			if ctx.Err() != nil {
				return nil, unavailable("SUMMARY_UNAVAILABLE")
			}
			if kerrors.IsUnauthorized(err) {
				return nil, err
			}
			if err != nil || device != nil {
				item.State = readState(err)
				if err == nil {
					item.DevicePolicy = device
				}
				out.Items = append(out.Items, item)
				continue
			}
		}
		current, err := s.getForActor(ctx, scoped, principal.ID)
		if ctx.Err() != nil {
			return nil, unavailable("SUMMARY_UNAVAILABLE")
		}
		if kerrors.IsUnauthorized(err) {
			return nil, err
		}
		item.State = readState(err)
		if err == nil {
			item.Current = current
			if current.Revision != 0 {
				item.WorkState = v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_UNKNOWN
				if current.WorkId != "" && !nilValue(s.work) {
					work, workErr := s.work.GetCommitWorkForActor(ctx, principal.ID, &v1.GetCommitWorkRequest{TenantId: subject.TenantId, ResourceId: current.ResourceId, WorkId: current.WorkId})
					if kerrors.IsUnauthorized(workErr) {
						return nil, workErr
					}
					item.WorkState = readState(workErr)
					if workErr == nil {
						if work == nil || work.TenantId != subject.TenantId || work.ResourceId != current.ResourceId || work.WorkId != current.WorkId || work.Revision != current.Revision {
							item.WorkState = v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_UNKNOWN
						} else {
							item.Work = work
						}
					}
				}
			}
		}
		out.Items = append(out.Items, item)
	}
	if ctx.Err() != nil || proto.Size(out) > MaxResponseBytes {
		return nil, unavailable("SUMMARY_UNAVAILABLE")
	}
	return out, nil
}

func readState(err error) v1.RoleBindingReadState {
	switch {
	case err == nil:
		return v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_AVAILABLE
	case kerrors.IsForbidden(err):
		return v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_FORBIDDEN
	case kerrors.IsNotFound(err):
		return v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_NOT_FOUND
	default:
		return v1.RoleBindingReadState_ROLE_BINDING_READ_STATE_UNKNOWN
	}
}
