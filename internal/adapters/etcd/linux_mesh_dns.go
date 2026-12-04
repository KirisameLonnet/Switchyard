package etcd

import (
	"context"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) useMeshDNSGroups(ctx context.Context, keys commitKeys, request controller.AtomicCommit, baseline domain.CompilationInputs,
	guards []clientv3.Cmp,
) (domain.CompilationInputs, []clientv3.Cmp, []clientv3.Op, error) {
	refs, preparedPF, err := compiler.MeshDNSPublicationReferences(baseline, request.Content, request.ExpectedRevision)
	if err != nil {
		return baseline, nil, nil, controller.RejectCompilation(err)
	}
	for _, ref := range preparedPF {
		_, guard, err := s.authorizedDNSDomainGroup(ctx, request, ref)
		if err != nil {
			return baseline, nil, nil, err
		}
		guards = append(guards, guard)
	}
	if len(refs) == 0 && !compiler.CompilationInputsContainPinnedLinuxMeshDNS(baseline) {
		return baseline, guards, nil, nil
	}
	groups := make([]domain.DNSDomainGroup, 0, len(refs))
	for _, ref := range refs {
		group, guard, err := s.authorizedDNSDomainGroup(ctx, request, ref)
		if err != nil {
			return baseline, nil, nil, err
		}
		groups = append(groups, group)
		guards = append(guards, guard)
	}
	frozen, err := compiler.WithLinuxMeshDNSGroups(baseline, groups)
	if err != nil {
		return baseline, nil, nil, controller.RejectCompilation(err)
	}
	raw := mustEncodeCompilationInputs(frozen)
	if len(raw) > maxCompilationInputs {
		return baseline, nil, nil, controller.ErrPlanRejected
	}
	input := inputsKey(keys)
	history := inputGenerationKey(input, frozen.Generation)
	guards = append(guards, recordCondition(history, nil))
	return frozen, guards, []clientv3.Op{
		clientv3.OpPut(input, raw),
		clientv3.OpPut(history, raw),
		clientv3.OpPut(inputFenceKey(input), inputFenceValue(frozen.Generation, []byte(raw))),
	}, nil
}
