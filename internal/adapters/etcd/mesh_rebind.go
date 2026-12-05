package etcd

import (
	"context"
	"reflect"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type withdrawnMeshPath struct {
	path compiler.MeshRouteInput
	work string
}

type publishedMeshRetirements struct {
	active    []compiler.MeshRouteInput
	withdrawn []withdrawnMeshPath
	pins      []clientv3.Cmp
}

func retiredMeshDiagnostic(code, field string) error {
	return controller.RejectCompilation(compiler.CompileDiagnostic{Code: code, Field: field})
}

// readPublishedMeshRetirements starts at the authorized immutable publication;
// unavailable live inventory is never evidence that a path was withdrawn.
func (s *Store) readPublishedMeshRetirements(ctx context.Context, req controller.AtomicCommit) (publishedMeshRetirements, error) {
	var state publishedMeshRetirements
	paths, err := s.PublishedMeshPaths(ctx, req)
	if err != nil || len(paths) == 0 {
		return state, err
	}
	keys := keysFor(s.root, req, 0, "")
	var release DeviceMeshRelease
	checked := make(map[domain.NodeRecoveryScope]*domain.PFScopeRetirementSuccessor)
	for _, path := range paths {
		origin, exit := path.Request.Origin.Scope, path.Request.Exit.Scope
		if _, seen := checked[origin]; !seen {
			key := pfScopeRetirementKey(s.root, origin)
			rows, err := s.readAuthorizedWorkRanges(ctx, req, keys, nil, []clientv3.Op{clientv3.OpGet(key)})
			if err != nil {
				return state, err
			}
			markerRow := oneWorkListRow(rows[0])
			state.pins = append(state.pins, recordCondition(key, markerRow))
			if markerRow == nil {
				checked[origin] = nil
			} else {
				marker, err := readPFScopeRetirementMarker(markerRow, s.root, s.IdentityAuthority())
				if err != nil {
					return state, controller.ErrOutcomeUnknown
				}
				checked[origin] = &domain.PFScopeRetirementSuccessor{Retired: origin, WorkID: marker.WorkID}
			}
		}
		marker := checked[origin]
		if marker == nil {
			state.active = append(state.active, path)
			continue
		}
		if release.WorkID == "" {
			release, err = s.ReadDeviceMeshRelease(ctx, req)
			if err != nil {
				return state, err
			}
		}
		_, activation, predecessorPins, err := s.pinMeshInstalledPreparation(ctx, req, exit, compiler.RoutePlatformOpenWrt, nil)
		if err != nil || activation.Receipt.Permit.Assignment.Release != release.identity {
			return state, retiredMeshDiagnostic(compiler.MeshRetirementUnverified, "capabilities.publishedPath")
		}
		proof, pins, err := s.pinPFScopeRetirementSuccessor(ctx, exit, activation)
		if err != nil || proof == nil || proof.WorkID != marker.WorkID ||
			!compiler.PFRetirementCoversPublishedPath(path, release.Paths, *proof) {
			return state, retiredMeshDiagnostic(compiler.MeshRetirementUnverified, "capabilities.publishedPath")
		}
		state.withdrawn = append(state.withdrawn, withdrawnMeshPath{path: path, work: proof.WorkID})
		state.pins = append(state.pins, predecessorPins...)
		state.pins = append(state.pins, pins...)
	}
	state.pins = uniqueDevicePolicyGuards(state.pins)
	return state, nil
}

// PublishedRetiredMeshRole reports retirement only for a role on the exact
// authorized policy, without broadening live inventory visibility.
func (s *Store) PublishedRetiredMeshRole(ctx context.Context, req controller.AtomicCommit, subject string) (bool, error) {
	paths, err := s.PublishedMeshPaths(ctx, req)
	if err != nil {
		return false, err
	}
	for _, path := range paths {
		if path.Request.SubjectID != subject {
			continue
		}
		key := pfScopeRetirementKey(s.root, path.Request.Origin.Scope)
		rows, err := s.readAuthorizedWorkRanges(ctx, req, keysFor(s.root, req, 0, ""), nil, []clientv3.Op{clientv3.OpGet(key)})
		if err != nil {
			return false, err
		}
		if marker := oneWorkListRow(rows[0]); marker != nil {
			_, err = readPFScopeRetirementMarker(marker, s.root, s.IdentityAuthority())
			return err == nil, err
		}
	}
	return false, nil
}

func (s *Store) PreviouslyWithdrawnMeshRole(ctx context.Context, req controller.AtomicCommit, subject domain.RoleBindingSubject) (string, error) {
	retired, err := s.PublishedRetiredMeshRole(ctx, req, subject.SubjectID)
	if err != nil || !retired {
		return "", err
	}
	state, err := s.readPublishedMeshRetirements(ctx, req)
	if err != nil {
		return "", err
	}
	for _, withdrawn := range state.withdrawn {
		r := withdrawn.path.Request
		if r.Origin.Scope.NodeID == subject.NodeID && r.SubjectID == subject.SubjectID &&
			withdrawn.path.OriginIngressPointID == subject.IngressPointID {
			return withdrawn.work, nil
		}
	}
	return "", controller.ErrForbidden
}

func (s *Store) PrepareMeshPathSelection(ctx context.Context, req controller.AtomicCommit,
	path compiler.MeshRouteInput, replace string,
) ([]compiler.MeshRouteInput, *compiler.MeshPathRebind, error) {
	state, err := s.readPublishedMeshRetirements(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	rebind, err := selectMeshRebind(state.withdrawn, path, replace)
	if err != nil || rebind == nil {
		return state.active, nil, err
	}
	draft, err := s.readMeshRebindDraft(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	if err := validateMeshRebindDraft(req.TenantID, draft.Record.Draft, state.withdrawn, []compiler.MeshRouteInput{pathWithRebind(path, rebind)}); err != nil {
		return nil, nil, err
	}
	rebind.DraftRevision, rebind.DraftDigest = draft.snapshot.ModRevision, draft.Record.DraftDigest
	return state.active, rebind, nil
}

func pathWithRebind(path compiler.MeshRouteInput, rebind *compiler.MeshPathRebind) compiler.MeshRouteInput {
	path.Rebind = rebind
	return path
}

func selectMeshRebind(withdrawn []withdrawnMeshPath, next compiler.MeshRouteInput, replace string) (*compiler.MeshPathRebind, error) {
	if len(withdrawn) == 0 && replace == "" {
		return nil, nil
	}
	var matches []string
	var work string
	var omitted []string
	for _, old := range withdrawn {
		id := compiler.MeshPathIdentity(old.path)
		omitted = append(omitted, id)
		if compiler.MeshRebindMatches(old.path, next) {
			matches = append(matches, id)
			if id == replace {
				work = old.work
			}
		}
	}
	if replace == "" {
		field := "capabilities.publishedPath"
		if len(matches) == 1 {
			field = "meshReplacement." + matches[0]
		}
		return nil, retiredMeshDiagnostic(compiler.MeshRebindRequired, field)
	}
	if work == "" {
		return nil, retiredMeshDiagnostic(compiler.MeshRetiredRole, "capabilities.publishedPath")
	}
	slices.Sort(omitted)
	return &compiler.MeshPathRebind{Replaces: replace, RetirementWork: work, WithdrawnPaths: omitted}, nil
}

func (s *Store) readMeshRebindDraft(ctx context.Context, req controller.AtomicCommit) (policyPackageState, error) {
	draft, err := s.readPolicyPackage(ctx, controller.AtomicIntentRead{TenantID: req.TenantID,
		ResourceID: req.ResourceID, AuthorizationFence: req.AuthorizationFence})
	if err != nil {
		return draft, err
	}
	if draft.snapshot == nil || draft.Record.Archived || draft.Record.PublishedRevision != req.ExpectedRevision {
		return draft, controller.ErrRevisionConflict
	}
	return draft, nil
}

func validateMeshRebindDraft(tenant string, raw []byte, withdrawn []withdrawnMeshPath, paths []compiler.MeshRouteInput) error {
	analysis, err := compiler.AnalyzePolicyDraftSnapshot(tenant, domain.Snapshot{Kind: domain.SnapshotIntent,
		Version: "mesh-rebind-draft", Content: raw, Digest: digestBytes(raw)})
	if err != nil {
		return controller.RejectCompilation(err)
	}
	for _, path := range paths {
		routes, err := compiler.MeshDraftRoutesPath(analysis.Resolved.Policy, path)
		if err != nil || !routes {
			return retiredMeshDiagnostic(compiler.MeshRetiredRole, "capabilities.selectedPath")
		}
	}
	for _, old := range withdrawn {
		id := compiler.MeshPathIdentity(old.path)
		explicit := slices.ContainsFunc(paths, func(path compiler.MeshRouteInput) bool {
			return path.Rebind != nil && path.Rebind.Replaces == id &&
				path.Request.Class.Source == old.path.Request.Class.Source
		})
		if explicit {
			continue // A reused address belongs to the explicitly selected new role.
		}
		routes, err := compiler.MeshDraftRoutesPath(analysis.Resolved.Policy, old.path)
		if err != nil || routes {
			return retiredMeshDiagnostic(compiler.MeshRetiredRole, "capabilities.publishedPath")
		}
	}
	return nil
}

func (s *Store) meshRebindGuards(ctx context.Context, req controller.AtomicCommit,
	paths []compiler.MeshRouteInput, publishing bool,
) ([]clientv3.Cmp, error) {
	state, err := s.readPublishedMeshRetirements(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(state.withdrawn) == 0 {
		if slices.ContainsFunc(paths, func(path compiler.MeshRouteInput) bool { return path.Rebind != nil }) {
			return nil, controller.ErrRevisionConflict
		}
		return state.pins, nil
	}
	replacements := slices.DeleteFunc(slices.Clone(paths), func(path compiler.MeshRouteInput) bool { return path.Rebind == nil })
	if len(replacements) == 0 {
		return nil, retiredMeshDiagnostic(compiler.MeshRetiredRole, "capabilities.publishedPath")
	}
	draft, err := s.readMeshRebindDraft(ctx, req)
	if err != nil {
		return nil, err
	}
	if publishing && digestBytes(req.Content) != draft.Record.DraftDigest {
		return nil, controller.ErrRevisionConflict
	}
	for _, path := range replacements {
		exact, err := selectMeshRebind(state.withdrawn, path, path.Rebind.Replaces)
		if err != nil || exact == nil {
			return nil, controller.ErrRevisionConflict
		}
		exact.DraftRevision, exact.DraftDigest = draft.snapshot.ModRevision, draft.Record.DraftDigest
		if !reflect.DeepEqual(path.Rebind, exact) {
			return nil, controller.ErrRevisionConflict
		}
	}
	if err := validateMeshRebindDraft(req.TenantID, draft.Record.Draft, state.withdrawn, replacements); err != nil {
		return nil, err
	}
	return append(state.pins, recordCondition(draft.metadataKey, draft.snapshot), recordCondition(draft.archiveKey, nil)), nil
}

func (s *Store) meshRebindPublicationGuards(ctx context.Context, req controller.AtomicCommit, inputs domain.CompilationInputs) ([]clientv3.Cmp, error) {
	version, err := compiler.ReleaseCompilerVersion(inputs.Capabilities)
	if err != nil || version != compiler.MixedRouteReleaseCompilerV3 {
		return nil, err
	}
	paths, err := compiler.MixedMeshPublicationInputs(inputs.TenantID, inputs.Capabilities, time.Now())
	if err != nil {
		// Check retirement before freshness so an offline role receives the
		// actionable diagnostic instead of a request to refresh its report.
		if _, blocked := s.meshRebindGuards(ctx, req, nil, true); blocked != nil {
			return nil, blocked
		}
		return nil, controller.RejectCompilation(err)
	}
	return s.meshRebindGuards(ctx, req, paths, true)
}
