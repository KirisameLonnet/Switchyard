package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type MeshRetirementPreparationNeeded struct {
	Scope    domain.NodeRecoveryScope
	Platform domain.NodeEnrollmentPlatform
	Sources  []domain.MeshDeviceSource
}

func (e *MeshRetirementPreparationNeeded) Error() string {
	return "native mesh retirement preparation required"
}

func (s *Store) StartMeshRetirementPreparation(ctx context.Context, req controller.AtomicCommit, operation string,
	needed MeshRetirementPreparationNeeded,
) (PolicyPreparationView, error) {
	scope := needed.Scope
	switch needed.Platform {
	case domain.NodeEnrollmentOPNsense:
		return s.StartOPNsenseMeshPreparation(ctx, req, operation, compiler.MeshRouteInput{
			BaseRevision: req.ExpectedRevision, ProposedPFOrigin: true, WithdrawPF: needed.Sources,
			Request: compiler.ObservedTopologyRequest{TenantID: scope.TenantID, Origin: compiler.TopologyEndpoint{Scope: scope}},
		})
	case domain.NodeEnrollmentOpenWrt:
		guards, local, err := s.pinOpenWrtLocalCheckpoint(ctx, req, scope)
		if err != nil {
			return PolicyPreparationView{}, err
		}
		guards, err = s.pinMeshPolicyForPreparation(ctx, req, scope, guards)
		if err != nil {
			return PolicyPreparationView{}, err
		}
		prior, receipt, guards, err := s.pinMeshInstalledPreparation(ctx, req, scope, compiler.RoutePlatformOpenWrt, guards)
		if err != nil {
			return PolicyPreparationView{}, err
		}
		if prior.OpenWrt == nil || !reflect.DeepEqual(prior.OpenWrt.MeshLocalNeutral, local.proof) ||
			!reflect.DeepEqual(prior.OpenWrt.MeshLocalActive, local.active) {
			return PolicyPreparationView{}, preparationRequired()
		}
		terminal := domain.OpenWrtMeshPreparation{PolicyResourceID: req.ResourceID, PolicyRevision: req.ExpectedRevision,
			Predecessor: &receipt, Prior: &prior.OpenWrt.Preparation, WithdrawSources: needed.Sources, RetireTerminal: true}
		target := req
		target.ResourceID, target.ExpectedRevision = domain.EnrolledPolicyTargetResourceID(scope), 0
		target.ExpectedRevision = local.bind(&terminal)
		target.Content, err = compiler.OpenWrtMeshIntent(req.TenantID, terminal)
		if err != nil {
			return PolicyPreparationView{}, preparationRequired()
		}
		return s.startPolicyPreparation(ctx, target, operation, policyPreparationSpec{openWrt: &terminal, pins: guards})
	default:
		return PolicyPreparationView{}, controller.ErrInvalidRequest
	}
}

func (s *Store) PrepareMeshRetirement(ctx context.Context, req controller.AtomicCommit) (uint64, error) {
	keys := keysFor(s.root, req, 0, "")
	current, guards, err := s.readCompilationScope(ctx, req, keys, req.ExpectedRevision)
	if err != nil {
		return 0, err
	}
	if req.ExpectedRevision == 0 || current.Generation == 0 || current.Generation == math.MaxUint64 {
		return 0, meshPreparationUnavailable()
	}
	prepared, pins, err := s.rebuildMeshRetirement(ctx, req, current)
	if err != nil {
		return 0, err
	}
	if err := compiler.ValidateMixedMeshPreparation(prepared); err != nil {
		return 0, controller.RejectCompilation(err)
	}
	guards = append(append(guards, pins...), s.authConditions(keys, req.AuthorizationFence)...)
	return s.storePreparedMeshInputs(ctx, keys, req, current, prepared, uniqueDevicePolicyGuards(guards))
}

func (s *Store) meshRetirementPublicationGuards(ctx context.Context, req controller.AtomicCommit, inputs domain.CompilationInputs) ([]clientv3.Cmp, error) {
	if compiler.MixedMeshRetirementRevision(inputs.Capabilities) == 0 {
		return nil, nil
	}
	prepared, pins, err := s.rebuildMeshRetirement(ctx, req, inputs)
	if err != nil || prepared.Capabilities.Digest != inputs.Capabilities.Digest {
		return nil, meshEvidenceChanged()
	}
	return pins, nil
}

func (s *Store) rebuildMeshRetirement(ctx context.Context, req controller.AtomicCommit, inputs domain.CompilationInputs,
) (domain.CompilationInputs, []clientv3.Cmp, error) {
	var empty domain.CompilationInputs
	release, err := s.ReadDeviceMeshRelease(ctx, req)
	if err != nil {
		return empty, nil, err
	}
	byNode, err := meshRetirementScopes(release.Paths, req.TenantID)
	if err != nil {
		return empty, nil, err
	}
	var linux []compiler.LinuxStagedPlan
	var pf []compiler.OPNsensePolicyCapabilities
	var openWrt []compiler.OpenWrtPolicyCapabilities
	var conditions []clientv3.Cmp
	for _, node := range byNode {
		var pins []clientv3.Cmp
		platform := compiler.RoutePlatform(node.Platform)
		if node.Platform == "" {
			platform = compiler.RoutePlatformLinux
			owner := meshRoutingOwnerKey(s.root, node.Scope.NodeID, node.Scope.NamespaceID)
			read, err := s.txn(ctx).Then(clientv3.OpGet(owner)).Commit()
			if err != nil {
				return empty, nil, err
			}
			rows, err := transactionReads(read.Responses, 1)
			if err != nil || !matchesMeshRoutingOwner(rows[0], req) {
				return empty, nil, ErrDevicePolicyTargetOccupied
			}
			pins = append(pins, recordCondition(owner, rows[0]))
		} else {
			pins, err = s.pinMeshPolicyForPreparation(ctx, req, node.Scope, nil)
			if err != nil {
				return empty, nil, err
			}
		}
		prior, proof, pins, err := s.pinMeshInstalledPreparation(ctx, req, node.Scope, platform, pins)
		if err != nil {
			return empty, nil, err
		}
		conditions = append(conditions, pins...)
		if platform == compiler.RoutePlatformLinux {
			if prior.Linux == nil {
				return empty, nil, preparationRequired()
			}
			linux = append(linux, *prior.Linux)
			continue
		}
		if platform == compiler.RoutePlatformOpenWrt {
			native, local, err := s.pinOpenWrtLocalCheckpoint(ctx, req, node.Scope)
			if err != nil || prior.OpenWrt == nil || !reflect.DeepEqual(local.proof, prior.OpenWrt.MeshLocalNeutral) ||
				!reflect.DeepEqual(local.active, prior.OpenWrt.MeshLocalActive) {
				return empty, nil, preparationRequired()
			}
			conditions = append(conditions, native...)
		} else if prior.OPNsense != nil && prior.OPNsense.Native.Policy != nil {
			var native []clientv3.Cmp
			staged := compiler.OPNsenseMeshStagedLocal(*prior.OPNsense.Native.Policy, proof)
			if staged != nil {
				native, err = s.pinMeshStagedLocal(ctx, req, node.Scope, staged, nil)
			} else {
				native, _, err = s.pinMeshNativeTargetBasis(ctx, req, node.Scope, nil, prior.OPNsense.Native.Policy.MeshLocal)
			}
			if err != nil {
				return empty, nil, err
			}
			conditions = append(conditions, native...)
		} else {
			return empty, nil, preparationRequired()
		}
		raw, pins, err := s.loadMeshNativePreparation(ctx, req, node.Scope, node.Platform, node.Sources)
		if errors.Is(err, controller.ErrPlanRejected) {
			return empty, nil, &node
		}
		if err != nil {
			return empty, nil, err
		}
		conditions = append(conditions, pins...)
		switch node.Platform {
		case domain.NodeEnrollmentOPNsense:
			var prepared compiler.OPNsensePolicyCapabilities
			if json.Unmarshal(raw, &prepared) != nil || !compiler.OPNsensePolicyWithdrawsMesh(prepared.Preparation) {
				return empty, nil, &node
			}
			before, after := prior.OPNsense.Native.Policy, prepared.Preparation
			if after.Removal != nil && !compiler.OPNsensePolicyRemovalMatches(after.Program, before.Program) ||
				after.Removal == nil && !reflect.DeepEqual(after.WithdrawFrom, &before.Program) {
				return empty, nil, &node
			}
			pf = append(pf, prepared)
		case domain.NodeEnrollmentOpenWrt:
			var prepared compiler.OpenWrtPolicyCapabilities
			if prior.OpenWrt == nil || json.Unmarshal(raw, &prepared) != nil {
				return empty, nil, &node
			}
			predecessor := compiler.OpenWrtPolicyProgramDigest(prior.OpenWrt.Preparation.Candidate.Program)
			if prepared.Model.RemovalOf != predecessor && prepared.MeshRetirementOf != predecessor {
				return empty, nil, &node
			}
			openWrt = append(openWrt, prepared)
		}
	}
	prepared, err := compiler.PrepareMixedMeshRetirementInputs(inputs, req.ExpectedRevision, linux, pf, openWrt)
	if err != nil {
		return empty, nil, controller.RejectCompilation(err)
	}
	return prepared, uniqueDevicePolicyGuards(conditions), nil
}

func meshRetirementScopes(paths []compiler.MeshPathPin, tenant string) ([]MeshRetirementPreparationNeeded, error) {
	if len(paths) == 0 || len(paths[0].Forward) < 2 {
		return nil, preparationRequired()
	}
	first := paths[0]
	nodes := make(map[compiler.RouteScope]MeshRetirementPreparationNeeded)
	add := func(scope compiler.RouteScope, platform domain.NodeEnrollmentPlatform, source domain.MeshDeviceSource) bool {
		row, exists := nodes[scope]
		if exists && row.Platform != platform {
			return false
		}
		row.Scope = domain.NodeRecoveryScope{TenantID: tenant, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}
		row.Platform = platform
		if source.SubjectID != "" && !slices.Contains(row.Sources, source) {
			row.Sources = append(row.Sources, source)
		}
		nodes[scope] = row
		return true
	}
	for _, pin := range paths {
		if len(pin.Forward) < 2 || pin.Forward[0] != first.Forward[0] || pin.SubjectID != first.SubjectID ||
			pin.OriginIngressPointID == "" || pin.OriginIngressPointID != first.OriginIngressPointID ||
			!pin.PreparedPFOrigin.Valid() || pin.Terminal != compiler.RoutePlatformOpenWrt {
			return nil, preparationRequired()
		}
		origin, terminal := pin.Forward[0], pin.Forward[len(pin.Forward)-1]
		role := domain.RoleBindingSubject{TenantID: tenant, NodeID: origin.NodeID, IngressPointID: pin.OriginIngressPointID, SubjectID: pin.SubjectID}
		if !add(origin, domain.NodeEnrollmentOPNsense, domain.MeshDeviceSource{SubjectID: domain.RoleBindingResourceID(role), Address: pin.Source}) ||
			!add(terminal, domain.NodeEnrollmentOpenWrt, domain.MeshDeviceSource{SubjectID: pin.SubjectID, Address: pin.Source}) {
			return nil, preparationRequired()
		}
		for _, scope := range pin.Forward[1 : len(pin.Forward)-1] {
			if !add(scope, "", domain.MeshDeviceSource{}) {
				return nil, preparationRequired()
			}
		}
	}
	for _, pin := range paths {
		for _, scope := range pin.Return {
			if _, exists := nodes[scope]; !exists {
				return nil, preparationRequired()
			}
		}
	}
	var result []MeshRetirementPreparationNeeded
	for _, node := range nodes {
		result = append(result, node)
	}
	slices.SortFunc(result, func(a, b MeshRetirementPreparationNeeded) int {
		if a.Scope.NodeID < b.Scope.NodeID {
			return -1
		}
		if a.Scope.NodeID > b.Scope.NodeID {
			return 1
		}
		if a.Scope.NamespaceID < b.Scope.NamespaceID {
			return -1
		}
		if a.Scope.NamespaceID > b.Scope.NamespaceID {
			return 1
		}
		return 0
	})
	return result, nil
}
