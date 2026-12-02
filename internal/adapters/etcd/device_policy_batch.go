package etcd

import (
	"context"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type DevicePolicyRoleRevision struct {
	Subject  domain.RoleBindingSubject
	Revision uint64
}

type DevicePolicyBatchRowError struct {
	Subject domain.RoleBindingSubject
	Err     error
}

func (e *DevicePolicyBatchRowError) Error() string { return e.Err.Error() }
func (e *DevicePolicyBatchRowError) Unwrap() error { return e.Err }

func devicePolicyRowError(batch bool, subject domain.RoleBindingSubject, err error) error {
	if batch {
		return &DevicePolicyBatchRowError{Subject: subject, Err: err}
	}
	return err
}

func authorizeDevicePolicyRows(ctx context.Context, r controller.AtomicCommit, batch domain.DevicePolicyDeploymentBatch, explicitBatch bool, authorize DevicePolicyAuthorizer) error {
	for _, row := range batch.Rows {
		subject := row.Binding.Subject
		role := domain.RoleBindingResourceID(subject)
		if err := useDevicePolicyGrant(ctx, authorize.AuthorizeCommit, r, role, controller.CommitIntentOperation); err != nil {
			return devicePolicyRowError(explicitBatch, subject, err)
		}
		if explicitBatch {
			if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, r, role, domain.AuthOperationIntentRead); err != nil {
				return devicePolicyRowError(true, subject, err)
			}
			if policy := row.Binding.Policy; policy != nil {
				if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, r, policy.ResourceID, domain.AuthOperationIntentRead); err != nil {
					return devicePolicyRowError(true, subject, err)
				}
			}
		}
	}
	return nil
}

func devicePolicyDeploymentView(view PolicyPreparationView, base uint64, batch domain.DevicePolicyDeploymentBatch, explicitBatch bool) DevicePolicyPreparationView {
	out := DevicePolicyPreparationView{PolicyPreparationView: view, BaseRevision: base, NodeRevision: batch.ExpectedNodeRevision + 1}
	if !explicitBatch {
		out.RoleRevision = batch.Rows[0].ExpectedRoleRevision + 1
		return out
	}
	out.RoleRevisions = make([]DevicePolicyRoleRevision, 0, len(batch.Rows))
	for _, row := range batch.Rows {
		out.RoleRevisions = append(out.RoleRevisions, DevicePolicyRoleRevision{Subject: row.Binding.Subject, Revision: row.ExpectedRoleRevision + 1})
	}
	return out
}

func (s *Store) replaceDevicePolicyRoles(ctx context.Context, current []domain.RoleBindingVersion, batch domain.DevicePolicyDeploymentBatch, explicitBatch bool) (
	[]domain.RoleBindingVersion, map[domain.RoleBindingSubject]bool, []clientv3.Cmp, error,
) {
	positions := slices.Clone(current)
	changed := make(map[domain.RoleBindingSubject]bool, len(batch.Rows))
	var pins []clientv3.Cmp
	for _, row := range batch.Rows {
		subject := row.Binding.Subject
		index := slices.IndexFunc(positions, func(v domain.RoleBindingVersion) bool { return v.Intent.Subject == subject })
		var before *domain.RoleBindingVersion
		if index >= 0 {
			before = &positions[index]
		}
		diff, err := domain.AssessRoleBindingChange(before, row.ExpectedRoleRevision, row.Binding)
		if err != nil {
			return nil, nil, nil, devicePolicyRowError(explicitBatch, subject, err)
		}
		if diff.Kind == domain.RoleBindingNoChange {
			return nil, nil, nil, devicePolicyRowError(explicitBatch, subject, domain.ErrRoleBindingRevision)
		}
		if explicitBatch && !row.Binding.Managed {
			_, guards, err := s.readRegisteredDevicePolicyRole(ctx, batch.Scope, subject)
			if err != nil {
				return nil, nil, nil, devicePolicyRowError(true, subject, err)
			}
			pins = append(pins, guards...)
		}
		replacement := domain.RoleBindingVersion{Revision: row.ExpectedRoleRevision + 1, Digest: diff.AfterDigest, Intent: row.Binding}
		if index >= 0 {
			positions[index] = replacement
		} else {
			positions = append(positions, replacement)
		}
		changed[subject] = true
	}
	if len(positions) > domain.MaxDevicePolicyRolesPerNode {
		return nil, nil, nil, devicePolicyUnavailable("the node reached its verified per-device policy limit")
	}
	slices.SortFunc(positions, domain.CompareDevicePolicyVersions)
	return positions, changed, pins, nil
}
