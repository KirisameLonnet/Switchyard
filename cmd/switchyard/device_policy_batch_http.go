package main

import (
	"errors"
	"net/http"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/binding"
)

const devicePolicyBatchPath = "/v1/device-policy:prepareBatch"

func (s devicePolicyBrowser) prepareBatch(ctx khttp.Context) error {
	var in v1.PrepareDevicePolicyBatchRequest
	if err := bindPolicyPackageHTTP(ctx, &in, 192<<10); err != nil {
		return err
	}
	if len(in.Rows) == 0 || len(in.Rows) > domain.MaxDevicePolicyRolesPerNode || in.ExpectedNodeRevision == nil || in.OperationId == "" {
		return devicePolicyError(controller.ErrInvalidRequest)
	}
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return err
	}
	batch := domain.DevicePolicyDeploymentBatch{ExpectedNodeRevision: *in.ExpectedNodeRevision,
		Rows: make([]domain.DevicePolicyRoleChange, 0, len(in.Rows))}
	for index, row := range in.Rows {
		if row.GetExpectedRoleRevision() == 0 && (row == nil || row.ExpectedRoleRevision == nil) {
			return devicePolicyError(controller.ErrInvalidRequest)
		}
		subject := deviceSubject(row.Subject)
		intent, err := binding.ParseDevicePolicyBinding(subject, row.Binding)
		if err != nil {
			return devicePolicyRowFailure(controller.ErrInvalidRequest, subject.SubjectID)
		}
		scope, err := s.roleScope(ctx, actor, subject, false)
		if err != nil {
			return devicePolicyRowFailure(err, subject.SubjectID)
		}
		if index == 0 {
			batch.Scope = scope
		} else if batch.Scope != scope {
			return devicePolicyRowFailure(controller.ErrInvalidRequest, subject.SubjectID)
		}
		batch.Rows = append(batch.Rows, domain.DevicePolicyRoleChange{Binding: intent, ExpectedRoleRevision: row.GetExpectedRoleRevision()})
	}
	target, destinations, err := s.findTarget(ctx, actor, batch.Scope, batch.Rows[0].Binding.Subject)
	if err != nil {
		return devicePolicyError(err)
	}
	if destinations == nil {
		return kerrors.New(http.StatusPreconditionFailed, "DEVICE_POLICY_UNAVAILABLE", "No verified native deployment target is available")
	}
	view, err := s.store.StartDevicePolicyBatchPreparation(ctx, target, in.OperationId, batch, s.authz)
	if err != nil {
		var row *etcd.DevicePolicyBatchRowError
		if errors.As(err, &row) {
			return devicePolicyRowFailure(row.Err, row.Subject.SubjectID)
		}
		return devicePolicyError(err)
	}
	return ctx.Result(http.StatusOK, devicePolicyPreviewMessage(view, target.ResourceID, ""))
}

func devicePolicyRowFailure(err error, subjectID string) error {
	mapped := devicePolicyError(err)
	if !domain.ValidPolicyPackageScope("device", subjectID) {
		return mapped
	}
	result := kerrors.FromError(mapped)
	metadata := make(map[string]string, len(result.Metadata)+1)
	for k, v := range result.Metadata {
		metadata[k] = v
	}
	metadata["subjectId"] = subjectID
	return result.WithMetadata(metadata)
}
