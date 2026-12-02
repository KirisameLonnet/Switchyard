package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// deviceEgressResolution resolves a stable registration against the same
// authorized native template used to prepare this node deployment.
type deviceEgressResolution struct {
	scope      domain.NodeRecoveryScope
	candidates []domain.InventoryEgressCandidate
	paths      map[registeredEgressPathKey][]int
	resolved   map[string]domain.DevicePolicyEgressResolution
}

func (r *deviceEgressResolution) load(scope domain.NodeRecoveryScope, template domain.CompilationInputs) error {
	version, err := compiler.ReleaseCompilerVersion(template.Capabilities)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(map[string]any{"schemaVersion": compiler.IntentSnapshotSchemaVersion, "tenantId": scope.TenantID, "defaultAction": map[string]string{"kind": "block"}, "rules": []string{}, "addressGroups": []string{}})
	seed := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "device-policy-template-egresses", Content: raw, Digest: digestBytes(raw)}
	r.candidates, err = compiler.InventoryEgressCatalog(scope.TenantID, version, []domain.Snapshot{seed, template.Inventory, template.Capabilities, template.Sources})
	if err != nil {
		return err
	}
	r.scope = scope
	r.paths = map[registeredEgressPathKey][]int{}
	r.resolved = map[string]domain.DevicePolicyEgressResolution{}
	for i, row := range r.candidates {
		if row.NodeID != scope.NodeID || row.NamespaceID != scope.NamespaceID || !row.PolicySelectable {
			continue
		}
		key := registeredEgressPathKey{row.NodeID, row.NamespaceID, row.Platform, row.NativeInterface, row.Family, row.Gateway}
		r.paths[key] = append(r.paths[key], i)
	}
	return nil
}

func (s *Store) readDevicePolicyRegisteredEgress(ctx context.Context, request controller.AtomicCommit, resolver *deviceEgressResolution, id string) (domain.DevicePolicyEgressResolution, []clientv3.Cmp, error) {
	var empty domain.DevicePolicyEgressResolution
	scope := controller.AtomicIntentRead{TenantID: request.TenantID, ResourceID: domain.EgressTargetResourceID(request.TenantID, id), AuthorizationFence: request.AuthorizationFence}
	state, err := s.readEgressRegistration(ctx, scope)
	if err != nil {
		return empty, nil, err
	}
	registration := state.storage.Record
	if registration.EgressID != id || registration.Archived || registration.Evidence.Selection.Interface.Scope.NodeRecoveryScope != resolver.scope {
		return empty, nil, devicePolicyEgressUnavailable("the registered egress is unavailable on this node")
	}
	matches := matchRegisteredEgressPaths(registration.Evidence, resolver.paths, resolver.candidates)
	if len(matches) == 0 {
		return empty, nil, devicePolicyEgressUnavailable("the registered path has no unique verified native lease on this node")
	}
	proof, livePins, err := s.readEgressPathEvidence(ctx, registration.Evidence.Selection, false)
	if errors.Is(err, controller.ErrPlanConflict) {
		return empty, nil, devicePolicyEgressUnavailable("the registered native path changed or has no fresh confirmed observation")
	}
	if err != nil {
		return empty, nil, err
	}
	if proof.NativeName != registration.Evidence.NativeName || proof.NativeConfigurationID != registration.Evidence.NativeConfigurationID {
		return empty, nil, devicePolicyEgressUnavailable("the registered native interface changed")
	}
	raw, err := json.Marshal(registration)
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	bound := domain.DevicePolicyEgressResolution{
		Registration: domain.EgressTargetReference{TenantID: registration.TenantID, EgressID: id, Revision: registration.Revision, Digest: digestBytes(raw)},
		Interface:    proof.Selection.Interface,
		PathDigest:   registeredEgressPathDigest(registration.Evidence),
		Endpoints:    registeredNativeEndpoints(resolver.candidates, matches),
	}
	if !bound.Valid(resolver.scope) {
		return empty, nil, devicePolicyEgressUnavailable("the registered families cannot share one exact native policy selector")
	}
	return bound, append(state.conditions, livePins...), nil
}

func registeredNativeEndpoints(candidates []domain.InventoryEgressCandidate, matches []int) []domain.EgressCandidateReference {
	endpoints := make([]domain.EgressCandidateReference, 0, len(matches))
	for _, i := range matches {
		row := candidates[i]
		endpoints = append(endpoints, domain.EgressCandidateReference{CandidateID: row.EgressID, LeaseID: row.LeaseID, Family: row.Family, SubjectID: row.SubjectID})
	}
	return endpoints
}

func registeredEgressPathDigest(proof domain.InventoryEgressSelectionProof) string {
	// The same path remains usable after a rename or newer observation.
	proof.ObservedAt, proof.Selection.ObservationSHA256 = "", ""
	proof.Selection.PathIDs = slices.Clone(proof.Selection.PathIDs)
	slices.Sort(proof.Selection.PathIDs)
	raw, _ := json.Marshal(proof)
	return digestBytes(raw)
}

func (s *Store) freezeDevicePolicyRegisteredEgresses(ctx context.Context, request controller.AtomicCommit, resolver *deviceEgressResolution,
	native *compiler.DevicePolicyBinding, ids []string, workspace domain.DevicePolicyWorkspace, changed bool, authorize DevicePolicyAuthorizer) ([]clientv3.Cmp, error) {
	var pins []clientv3.Cmp
	subject := native.Version.Intent.Subject
	if len(ids) > 0 && changed && authorize != nil {
		if err := useDevicePolicyGrant(ctx, authorize.AuthorizeInventoryObservationRead, request, resolver.scope.NodeID, domain.AuthOperationInventoryObservationRead); err != nil {
			return nil, err
		}
	}
	for _, id := range ids {
		if changed && authorize != nil {
			resource := domain.EgressTargetResourceID(request.TenantID, id)
			if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, request, resource, domain.AuthOperationIntentRead); err != nil {
				return nil, err
			}
		}
		resolution, found := resolver.resolved[id]
		if !found {
			result, guards, err := s.readDevicePolicyRegisteredEgress(ctx, request, resolver, id)
			if err != nil {
				return nil, err
			}
			resolution = result
			resolver.resolved[id] = result
			pins = append(pins, guards...)
		}
		for _, endpoint := range resolution.Endpoints {
			if endpoint.SubjectID != "" && endpoint.SubjectID != subject.SubjectID && endpoint.SubjectID != domain.RoleBindingResourceID(subject) {
				return nil, devicePolicyEgressUnavailable("the verified native egress lease belongs to another device")
			}
		}
		if !changed {
			i := slices.IndexFunc(workspace.RegisteredEgresses, func(current domain.DevicePolicyRoleEgress) bool {
				prior := current.Resolution
				return current.Subject == subject && prior.Registration.EgressID == id && prior.PathDigest == resolution.PathDigest &&
					slices.Equal(prior.Endpoints, resolution.Endpoints)
			})
			if i < 0 {
				return nil, devicePolicyEgressUnavailable("a device not selected in this change has a different registered egress path")
			}
			resolution = workspace.RegisteredEgresses[i].Resolution
		}
		native.RegisteredEgresses = append(native.RegisteredEgresses, resolution)
	}
	return pins, nil
}

func devicePolicyEgressUnavailable(details string) error {
	return controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unsupported-capability", Field: "binding.egressTargets", Details: details})
}
