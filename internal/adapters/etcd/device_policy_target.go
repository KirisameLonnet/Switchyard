package etcd

import (
	"context"
	"errors"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// DevicePolicyTarget checks if an independently authorized publication belongs to
// the node and has verified v2 native inputs. Opening an editor creates no intent.
func (s *Store) DevicePolicyTarget(ctx context.Context, request controller.AtomicCommit, scope domain.NodeRecoveryScope, subjects ...domain.RoleBindingSubject) (uint64, *domain.LinuxBlockScope, error) {
	if !validPolicyPreparationScope(request) || request.TenantID != scope.TenantID {
		return 0, nil, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, request, 0, "")
	reads, err := s.readAuthorizedWorkRanges(ctx, request, keys, nil, []clientv3.Op{
		clientv3.OpGet(keys.current), clientv3.OpGet(inputsKey(keys)), clientv3.OpGet(devicePolicyWorkspaceKey(s.root, scope)),
	})
	if err != nil {
		return 0, nil, err
	}
	if row := oneWorkListRow(reads[2]); row != nil {
		workspace, err := decodeDevicePolicyWorkspaceRecord(row)
		if err != nil || workspace.Scope != scope {
			return 0, nil, controller.ErrOutcomeUnknown
		}
		if workspace.PolicyResourceID != request.ResourceID {
			return 0, nil, nil
		}
	}
	inputs, err := decodeCompilationInputs(oneWorkListRow(reads[1]), request.TenantID, request.ResourceID)
	if err != nil || inputs.Generation == 0 {
		return 0, nil, err
	}
	nativeScope, supported := compiler.PolicyPreparationScope(inputs)
	if !supported || nativeScope != scope {
		return 0, nil, nil
	}
	_, matches, err := s.pinDevicePolicyTargetOwner(ctx, request, scope)
	if err != nil {
		return 0, nil, err
	}
	if !matches {
		if policyPreparationPlatform(inputs) != domain.NodeEnrollmentOPNsense || request.ResourceID != domain.EnrolledPolicyTargetResourceID(scope) {
			return 0, nil, nil
		}
		if len(subjects) != 0 && subjects[0].Valid() {
			basis, pins, err := s.pinDevicePolicyContinuation(ctx, request, scope, subjects[0])
			if err != nil || basis == nil {
				return 0, nil, publicPFContinuationError(err)
			}
			if _, err := s.readAuthorizedWorkRanges(ctx, request, keys, pins, nil); err != nil {
				return 0, nil, err
			}
		} else if _, matches, err := s.pinSealedDevicePolicyTarget(ctx, request, scope, false); err != nil || !matches {
			return 0, nil, err
		}
	}
	current, err := readCurrent(oneWorkListRow(reads[0]))
	if err != nil {
		return 0, nil, err
	}
	validated, _, err := s.readCompilationScope(ctx, request, keys, current.Revision)
	if err != nil {
		return 0, nil, err
	}
	verifiedScope, stillCompatible := compiler.PolicyPreparationScope(validated)
	if !stillCompatible || verifiedScope != scope {
		return 0, nil, nil
	}
	if _, _, err := s.admitPolicyPreparation(ctx, scope, policyPreparationPlatform(validated), true); err != nil {
		if errors.Is(err, domain.ErrNodeEnrollmentDenied) {
			return 0, nil, nil
		}
		return 0, nil, err
	}
	destinations, supported := compiler.DevicePolicyDestinationScope(validated)
	if !supported {
		return 0, nil, nil
	}
	return current.Revision, destinations, nil
}
