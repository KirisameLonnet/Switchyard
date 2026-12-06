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
		return logDevicePolicyMappedError(ctx, "prepareBatch", "http", "", err, "invalid-http-body")
	}
	if len(in.Rows) == 0 || len(in.Rows) > domain.MaxDevicePolicyRolesPerNode || in.ExpectedNodeRevision == nil || in.OperationId == "" {
		return devicePolicyRejection(ctx, "prepareBatch", "batch", in.OperationId, controller.ErrInvalidRequest)
	}
	actor, err := tenantMemberActor(ctx, s.auth)
	if err != nil {
		return logDevicePolicyMappedError(ctx, "prepareBatch", "batch", in.OperationId, err, "authentication-failed")
	}
	batch := domain.DevicePolicyDeploymentBatch{ExpectedNodeRevision: *in.ExpectedNodeRevision,
		Rows: make([]domain.DevicePolicyRoleChange, 0, len(in.Rows))}
	for index, row := range in.Rows {
		if row.GetExpectedRoleRevision() == 0 && (row == nil || row.ExpectedRoleRevision == nil) {
			return devicePolicyRejection(ctx, "prepareBatch", "batch", in.OperationId, controller.ErrInvalidRequest)
		}
		subject := deviceSubject(row.Subject)
		scopeLabel := devicePolicySubjectScope(subject, "")
		intent, err := binding.ParseDevicePolicyBinding(subject, row.Binding)
		if err != nil {
			return devicePolicyRowFailure(ctx, scopeLabel, in.OperationId, controller.ErrInvalidRequest, subject.SubjectID)
		}
		scope, err := s.roleScope(ctx, actor, subject, false)
		if err != nil {
			return devicePolicyRowFailure(ctx, scopeLabel, in.OperationId, err, subject.SubjectID)
		}
		if index == 0 {
			batch.Scope = scope
		} else if batch.Scope != scope {
			return devicePolicyRowFailure(ctx, devicePolicySubjectScope(subject, scope.NamespaceID), in.OperationId, controller.ErrInvalidRequest, subject.SubjectID)
		}
		batch.Rows = append(batch.Rows, domain.DevicePolicyRoleChange{Binding: intent, ExpectedRoleRevision: row.GetExpectedRoleRevision()})
	}
	batchScope := devicePolicySubjectScope(batch.Rows[0].Binding.Subject, batch.Scope.NamespaceID)
	target, destinations, err := s.findTarget(ctx, actor, batch.Scope, batch.Rows[0].Binding.Subject)
	if err != nil {
		return devicePolicyRejection(ctx, "prepareBatch", batchScope, in.OperationId, err)
	}
	if destinations == nil {
		return logDevicePolicyMappedError(ctx, "prepareBatch", batchScope, in.OperationId,
			kerrors.New(http.StatusPreconditionFailed, "DEVICE_POLICY_UNAVAILABLE", "No verified native deployment target is available"),
			"target-unavailable")
	}
	view, err := s.store.StartDevicePolicyBatchPreparation(ctx, target, in.OperationId, batch, s.authz)
	if err != nil {
		var row *etcd.DevicePolicyBatchRowError
		if errors.As(err, &row) {
			return devicePolicyRowFailure(ctx, devicePolicySubjectScope(row.Subject, batch.Scope.NamespaceID), in.OperationId, row.Err, row.Subject.SubjectID)
		}
		return devicePolicyRejection(ctx, "prepareBatch", batchScope, in.OperationId, err)
	}
	return ctx.Result(http.StatusOK, devicePolicyPreviewMessage(view, target.ResourceID, ""))
}

func devicePolicyRowFailure(ctx khttp.Context, scope, operationID string, err error, subjectID string) error {
	mapped := devicePolicyRejection(ctx, "prepareBatch", scope, operationID, err)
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
