package etcd

import (
	"context"
	"errors"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type registeredEgressPathKey struct {
	node, namespace, platform, device, family, gateway string
}

// Registered names decorate existing candidates. They cannot create candidates,
// repair an unavailable route, or change the resource/subject/lease selected
// by the compiler.
func (s *Store) attachRegisteredEgressAliases(ctx context.Context, request controller.AtomicCommit, inputPins []clientv3.Cmp, candidates []domain.InventoryEgressCandidate,
	resources []domain.ConsoleResourceAccess, deviceTemplate bool) error {
	paths := map[registeredEgressPathKey][]int{}
	readableNodes := map[string]bool{}
	for _, access := range resources {
		if slices.Contains(access.Operations, domain.AuthOperationInventoryObservationRead) {
			readableNodes[access.ResourceID] = true
		}
	}
	for i, row := range candidates {
		ref := domain.EgressCandidateReference{CandidateID: row.EgressID, LeaseID: row.LeaseID, Family: row.Family, SubjectID: row.SubjectID}
		if !readableNodes[row.NodeID] || !ref.Valid() || !row.PolicySelectable {
			continue
		}
		key := registeredEgressPathKey{row.NodeID, row.NamespaceID, row.Platform, row.NativeInterface, row.Family, row.Gateway}
		paths[key] = append(paths[key], i)
	}
	if len(paths) == 0 {
		return nil
	}

	matches := make(map[int]domain.EgressRegistration)
	ambiguous := make(map[int]bool)
	for _, access := range resources {
		if !domain.IsEgressTargetResourceID(access.ResourceID) || !slices.Contains(access.Operations, controller.IntentReadOperation) {
			continue
		}
		scope := controller.AtomicIntentRead{TenantID: request.TenantID, ResourceID: access.ResourceID, AuthorizationFence: request.AuthorizationFence}
		state, err := s.readEgressRegistration(ctx, scope)
		if err != nil {
			return err
		}
		record := state.storage.Record
		if record.Revision == 0 || record.Archived {
			continue
		}
		indices := matchRegisteredEgressPaths(record.Evidence, paths, candidates)
		if len(indices) == 0 || deviceTemplate && !domain.ValidDevicePolicyEgressEndpoints(registeredNativeEndpoints(candidates, indices)) {
			continue
		}
		proof, livePins, err := s.readEgressPathEvidence(ctx, record.Evidence.Selection, false)
		if errors.Is(err, controller.ErrPlanConflict) {
			continue
		}
		if err != nil {
			return err
		}
		if proof.NativeName != record.Evidence.NativeName || proof.NativeConfigurationID != record.Evidence.NativeConfigurationID {
			continue
		}
		pins := append(slices.Clone(inputPins), state.conditions...)
		pins = append(pins, livePins...)
		checked, err := s.txn(ctx).If(pins...).Then(clientv3.OpGet(state.metadata, clientv3.WithKeysOnly())).Commit()
		if err != nil || checked == nil {
			return controller.ErrOutcomeUnknown
		}
		if !checked.Succeeded || !(domain.InventoryObservation{ObservedAt: proof.ObservedAt}).FreshAt(time.Now()) {
			continue
		}
		for _, i := range indices {
			if _, present := matches[i]; present {
				ambiguous[i] = true
			}
			matches[i] = record
		}
	}
	for i, record := range matches {
		if !ambiguous[i] {
			candidates[i].RegisteredEgressID = record.EgressID
			candidates[i].RegisteredEgressAlias = record.Name
			candidates[i].RegisteredEgressRevision = record.Revision
		}
	}
	return nil
}

func matchRegisteredEgressPaths(proof domain.InventoryEgressSelectionProof, paths map[registeredEgressPathKey][]int, candidates []domain.InventoryEgressCandidate) []int {
	ref := proof.Selection.Interface
	var platform string
	switch ref.Source.Kind {
	case domain.InventoryLinuxNetlink:
		platform = "linux"
	case domain.InventoryOpenWrtNetifd:
		platform = "openwrt"
	case domain.InventoryOPNsenseConfigd:
		platform = "opnsense"
	default:
		return nil
	}
	var resolved []int
	for _, path := range proof.Paths {
		key := registeredEgressPathKey{ref.Scope.NodeID, ref.Scope.NamespaceID, platform, path.NativeDevice, path.Family, path.Gateway}
		var matches []int
		for _, i := range paths[key] {
			row := candidates[i]
			if (row.NativeConfigurationID != "" || platform == "opnsense") && row.NativeConfigurationID != proof.NativeConfigurationID {
				continue
			}
			if len(matches) > 0 {
				first := candidates[matches[0]]
				// PF may report an exact egress lease once per subject. Keep
				// every original subject boundary and reject competing leases.
				if platform != "opnsense" || first.EgressID != row.EgressID || first.LeaseID != row.LeaseID {
					return nil
				}
			}
			matches = append(matches, i)
		}
		if len(matches) == 0 {
			return nil
		}
		resolved = append(resolved, matches...)
	}
	return resolved
}
