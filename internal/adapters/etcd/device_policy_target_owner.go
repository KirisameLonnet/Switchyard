package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type devicePolicyTargetOwner struct {
	Scope       domain.NodeRecoveryScope `json:"scope"`
	ResourceID  string                   `json:"resourceId"`
	ProofDigest string                   `json:"proofSha256"`
	InputDigest string                   `json:"inputSha256"`
}

type devicePolicyTargetConflict struct {
	Source netip.Prefix
}

func (e *devicePolicyTargetConflict) Error() string { return ErrDevicePolicyTargetOccupied.Error() }
func (e *devicePolicyTargetConflict) Unwrap() error { return ErrDevicePolicyTargetOccupied }

// DevicePolicyConflictSource returns only the independently authorized source
// requested by the caller. It never discloses other rules in the installed mesh.
func DevicePolicyConflictSource(err error) (netip.Prefix, bool) {
	var target *devicePolicyTargetConflict
	if !errors.As(err, &target) {
		return netip.Prefix{}, false
	}
	return target.Source, true
}

func devicePolicySourceConflict(requested, installed []domain.OPNsensePolicySource) error {
	for _, source := range requested {
		for _, active := range installed {
			if compiler.OPNsensePolicySourcesOverlap(source, active) {
				return &devicePolicyTargetConflict{Source: source.Source}
			}
		}
	}
	return nil
}

// pinActiveMeshDeviceSource compares this client's signed current identity with
// the installed mesh, keeping the namespace-wide writer exclusion in force.
func (s *Store) pinActiveMeshDeviceSource(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope,
	subject domain.RoleBindingSubject,
) ([]clientv3.Cmp, bool, error) {
	role := r
	role.ResourceID = domain.RoleBindingResourceID(subject)
	resource, owned, err := s.DeviceMeshOwner(ctx, role, scope)
	if err != nil || !owned {
		return nil, owned, err
	}
	if resource == "" {
		return nil, true, ErrDevicePolicyTargetOccupied
	}
	keys := keysFor(s.root, r, 0, "")
	mesh := r
	mesh.ResourceID = resource
	meshKey := keysFor(s.root, mesh, 0, "").current
	ownerKey := meshRoutingOwnerKey(s.root, scope.NodeID, scope.NamespaceID)
	assignmentKey := routeStageAssignmentKey(s.root, scope)
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, []clientv3.Op{
		clientv3.OpGet(ownerKey), clientv3.OpGet(meshKey), clientv3.OpGet(assignmentKey),
	})
	if err != nil {
		return nil, true, err
	}
	owner, current, assignment := oneWorkListRow(rows[0]), oneWorkListRow(rows[1]), oneWorkListRow(rows[2])
	if owner == nil || string(owner.Value) != component(scope.TenantID)+"."+component(resource) || assignment == nil {
		return nil, true, controller.ErrRevisionConflict
	}
	head, err := readCurrent(current)
	if err != nil || head.Revision == 0 {
		return nil, true, controller.ErrRevisionConflict
	}
	mesh.ExpectedRevision = head.Revision
	pins := append(s.authConditions(keys, r.AuthorizationFence), recordCondition(ownerKey, owner), recordCondition(meshKey, current), recordCondition(assignmentKey, assignment))
	projection, proof, pins, err := s.pinMeshInstalledPreparation(ctx, mesh, scope, compiler.RoutePlatformOPNsense, pins)
	if err != nil || projection.OPNsense == nil || projection.OPNsense.Native.Policy == nil ||
		proof.Receipt.Permit.Assignment.Release.WorkID != head.WorkID {
		return nil, true, ErrDevicePolicyTargetOccupied
	}
	source, sourcePins, err := s.pinDevicePolicySource(ctx, scope, subject, nil)
	if err != nil {
		return nil, true, err
	}
	requested := make([]domain.OPNsensePolicySource, 0, len(source.Sources))
	for _, prefix := range source.Sources {
		requested = append(requested, domain.OPNsensePolicySource{Device: source.NativeDevice, Source: prefix})
	}
	active := projection.OPNsense.Native.Policy
	meshProgram := compiler.OPNsenseMeshAffectedProgram(active.Program, active.MeshLocal)
	if active.ContinuationProtection != nil {
		meshProgram = active.ContinuationProtection.Mesh
	}
	if err := devicePolicySourceConflict(requested, meshProgram.Model.Sources); err != nil {
		return nil, true, err
	}
	return append(pins, sourcePins...), true, nil
}

// RecheckMeshDevicePolicyTarget reuses the node's own sealed preparation when
// an exact, signed mesh predecessor is already active on a distinct source.
// The neutral challenge requires an unoccupied PF group.
func (s *Store) RecheckMeshDevicePolicyTarget(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope,
	subject domain.RoleBindingSubject, grants interface {
		DevicePolicyTargetAuthorizer
		DevicePolicyRoleReadAuthorizer
	},
) (DevicePolicyTargetRegistrationView, bool, error) {
	var empty DevicePolicyTargetRegistrationView
	if scope.TenantID != subject.TenantID || scope.NodeID != subject.NodeID || !subject.Valid() ||
		!validDeviceTargetRegistration(r, scope) {
		return empty, false, controller.ErrInvalidRequest
	}
	if err := authorizeDevicePolicyTarget(ctx, r, grants); err != nil {
		return empty, false, err
	}
	if err := useDevicePolicyGrant(ctx, grants.AuthorizeIntentRead, r, domain.RoleBindingResourceID(subject), domain.AuthOperationIntentRead); err != nil {
		return empty, false, err
	}
	pins, active, err := s.pinActiveMeshDeviceSource(ctx, r, scope, subject)
	if err != nil || !active {
		return empty, active, err
	}
	targetPins, matched, err := s.pinSealedDevicePolicyTarget(ctx, r, scope, false)
	if err != nil {
		return empty, true, err
	}
	if !matched {
		return empty, true, ErrDevicePolicyTargetOccupied
	}
	keys := keysFor(s.root, r, 0, "")
	pins = append(pins, targetPins...)
	currentKey := devicePolicyTargetJobPrefix(keys) + "current"
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, pins, []clientv3.Op{
		clientv3.OpGet(currentKey),
	})
	if err != nil {
		return empty, true, err
	}
	job := oneWorkListRow(rows[0])
	if job == nil || !validDigest(string(job.Value)) {
		return empty, true, ErrDevicePolicyTargetOccupied
	}
	view, err := s.GetDevicePolicyTargetRegistration(ctx, r, scope, string(job.Value), grants)
	if err != nil {
		return empty, true, err
	}
	if view.State != "registered" {
		return empty, true, ErrDevicePolicyTargetOccupied
	}
	if _, err := s.readAuthorizedWorkRanges(ctx, r, keys, append(pins, recordCondition(currentKey, job)), nil); err != nil {
		return empty, true, err
	}
	return view, true, nil
}

func decodeDevicePolicyTargetOwner(row *mvccpb.KeyValue, scope domain.NodeRecoveryScope) (devicePolicyTargetOwner, bool) {
	var out devicePolicyTargetOwner
	ok := durableAuthRecord(row, 2<<10) && immutableKV(row) && decode(row.Value, &out) == nil && out.Scope == scope &&
		domain.ValidPolicyPackageScope(scope.TenantID, out.ResourceID) && validDigest(out.ProofDigest) && validDigest(out.InputDigest)
	return out, ok
}

func (s *Store) pinUnusedDevicePolicyTarget(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope) ([]clientv3.Cmp, error) {
	keys := keysFor(s.root, r, 0, "")
	tenantPrefix := s.root + "/tenants/" + component(scope.TenantID)
	resourcePrefix := tenantPrefix + "/resources/"
	workPrefix := tenantPrefix + "/work/"
	nodePrefix := tenantPrefix + "/nodes/" + component(scope.NodeID) + "/"
	prefixes := []string{resourcePrefix, workPrefix, nodePrefix}
	nodeKey := devicePolicyTargetNodeKey(s.root, scope)
	reply, err := s.txn(ctx).If(s.authConditions(keys, r.AuthorizationFence)...).Then(
		clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), catalogRangeRead(resourcePrefix), catalogRangeRead(workPrefix),
		clientv3.OpGet(nodePrefix, clientv3.WithPrefix(), clientv3.WithKeysOnly(), clientv3.WithLimit(maxInventoryCatalogRecords+1)), clientv3.OpGet(nodeKey),
	).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.Revision <= 0 || reply.Header.Revision == math.MaxInt64 {
		return nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return nil, controller.ErrAuthorizationChanged
	}
	if len(reply.Responses) != 6 {
		return nil, controller.ErrOutcomeUnknown
	}
	auth, err := transactionReads(reply.Responses[:2], 2)
	if err != nil || !validFence(auth[0], auth[1], r) {
		return nil, controller.ErrAuthorizationChanged
	}
	owner, err := transactionReads(reply.Responses[5:], 1)
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if owner[0] != nil {
		return nil, ErrDevicePolicyTargetOccupied
	}
	var total int
	resources, err := catalogRangeRows(reply.Responses[2].GetResponseRange(), &total)
	if err != nil {
		return nil, err
	}
	exactPrefix := resourcePrefix + component(r.ResourceID) + "/"
	for path, row := range resources {
		if suffix, same := strings.CutPrefix(path, exactPrefix); same {
			switch {
			case suffix == "current", suffix == "identity", strings.HasPrefix(suffix, "versions/"), strings.HasPrefix(suffix, "work-index/"),
				strings.HasPrefix(suffix, "current-compilation-inputs"), suffix == "current-device-policy-owner", suffix == "current-device-policy-target":
				return nil, ErrDevicePolicyTargetOccupied
			}
		}
		if !strings.HasSuffix(path, "/current-compilation-inputs") {
			continue
		}
		resource, target, verified := compiledResourceReferencesNode(s.root, strings.TrimPrefix(path, resourcePrefix), row, scope)
		if !verified || resource == "" {
			return nil, controller.ErrOutcomeUnknown
		}
		if target {
			return nil, ErrDevicePolicyTargetOccupied
		}
	}
	works, err := catalogRangeRows(reply.Responses[3].GetResponseRange(), &total)
	if err != nil {
		return nil, err
	}
	for path, row := range works {
		if !strings.HasSuffix(path, "-release") {
			continue
		}
		var release releaseRecord
		if !immutableKV(row) || decode(row.Value, &release) != nil || release.TenantID != scope.TenantID || release.ResourceID == "" {
			return nil, controller.ErrOutcomeUnknown
		}
		if release.ResourceID == r.ResourceID {
			return nil, ErrDevicePolicyTargetOccupied
		}
		raw, ok := s.releaseBytes(ctx, release)
		if !ok {
			return nil, controller.ErrOutcomeUnknown
		}
		target, valid := nodeReferenceJSON(raw, scope.NodeID)
		if !valid {
			return nil, controller.ErrOutcomeUnknown
		}
		if target {
			return nil, ErrDevicePolicyTargetOccupied
		}
	}
	nodes := reply.Responses[4].GetResponseRange()
	if nodes == nil || nodes.More || len(nodes.Kvs) > maxInventoryCatalogRecords {
		return nil, controller.ErrOutcomeUnknown
	}
	for _, node := range nodes.Kvs {
		key, scoped := strings.CutPrefix(string(node.Key), nodePrefix)
		if !scoped || !nodeInventoryHistory(key) {
			return nil, ErrDevicePolicyTargetOccupied
		}
	}
	guards := []clientv3.Cmp{recordCondition(nodeKey, nil)}
	for _, prefix := range prefixes {
		guards = append(guards, clientv3.Compare(clientv3.ModRevision(prefix), "<", reply.Header.Revision+1).WithPrefix())
	}
	return guards, nil
}

func (s *Store) pinDevicePolicyTargetOwner(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope) ([]clientv3.Cmp, bool, error) {
	return s.pinSealedDevicePolicyTarget(ctx, r, scope, true)
}

func (s *Store) pinSealedDevicePolicyTarget(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope, checkMeshOwner bool) ([]clientv3.Cmp, bool, error) {
	keys := keysFor(s.root, r, 0, "")
	nodeKey, sealKey := devicePolicyTargetNodeKey(s.root, scope), devicePolicyTargetSealKey(keys)
	reads := []clientv3.Op{clientv3.OpGet(nodeKey), clientv3.OpGet(sealKey)}
	meshKey := meshRoutingOwnerKey(s.root, scope.NodeID, scope.NamespaceID)
	if checkMeshOwner {
		reads = append(reads, clientv3.OpGet(meshKey))
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, reads)
	if err != nil {
		return nil, false, err
	}
	node, seal := oneWorkListRow(rows[0]), oneWorkListRow(rows[1])
	pins := []clientv3.Cmp{recordCondition(nodeKey, node), recordCondition(sealKey, seal)}
	if checkMeshOwner {
		if owner := oneWorkListRow(rows[2]); owner != nil {
			return nil, false, nil
		}
		pins = append(pins, recordCondition(meshKey, nil))
	}
	if node == nil && seal == nil {
		return pins, true, nil
	}
	record, valid := decodeDevicePolicyTargetOwner(node, scope)
	if !valid {
		return nil, false, controller.ErrOutcomeUnknown
	}
	if record.ResourceID != r.ResourceID {
		return pins, false, nil
	}
	if !sameDurableAssignment(node, seal) {
		return nil, false, controller.ErrOutcomeUnknown
	}
	historical := inputGenerationKey(inputsKey(keys), 1)
	proofRows, err := s.readAuthorizedWorkRanges(ctx, r, keys, pins, []clientv3.Op{clientv3.OpGet(historical)})
	if err != nil {
		return nil, false, err
	}
	input := oneWorkListRow(proofRows[0])
	if !immutableKV(input) || input.ModRevision != node.ModRevision || record.InputDigest != digestBytes(input.Value) {
		return nil, false, controller.ErrOutcomeUnknown
	}
	return append(pins, recordCondition(historical, input)), true, nil
}

func (s *Store) pinMeshNativeTarget(ctx context.Context, request controller.AtomicCommit, scope domain.NodeRecoveryScope, sources ...domain.OPNsensePolicySource) ([]clientv3.Cmp, error) {
	pins, _, err := s.pinMeshNativeTargetBasis(ctx, request, scope, sources, nil)
	return pins, err
}

type independentPFBasis struct {
	preparation domain.OPNsensePolicyPreparation
	receipt     domain.SignedOPNsenseInstallation
	template    domain.OPNsensePolicyPreparation
}

// A mesh preparation for a new PF source may adopt the last confirmed
// local rules. At publication the candidate must name that exact baseline.
func (s *Store) pinMeshNativeTargetBasis(ctx context.Context, request controller.AtomicCommit, scope domain.NodeRecoveryScope,
	sources []domain.OPNsensePolicySource, expected *domain.OPNsenseMeshLocalBaseline,
) ([]clientv3.Cmp, *independentPFBasis, error) {
	target := request
	target.ResourceID, target.ExpectedRevision = domain.EnrolledPolicyTargetResourceID(scope), 0
	auth, err := authorizer.New(s)
	if err != nil {
		return nil, nil, controller.ErrAuthorizationUnknown
	}
	if err := useDevicePolicyGrant(ctx, auth.AuthorizeCommit, target, target.ResourceID, controller.CommitIntentOperation); err != nil {
		return nil, nil, err
	}
	if err := useDevicePolicyGrant(ctx, auth.AuthorizeIntentRead, target, target.ResourceID, controller.IntentReadOperation); err != nil {
		return nil, nil, err
	}
	pins, owned, err := s.pinSealedDevicePolicyTarget(ctx, target, scope, false)
	if err != nil {
		return nil, nil, err
	}
	if !owned {
		return nil, nil, ErrDevicePolicyTargetOccupied
	}
	keys := keysFor(s.root, target, 0, "")
	empty := []string{keys.current, keys.identity, devicePolicyWorkspaceKey(s.root, scope), devicePolicyOwnerKey(keys)}
	reads := make([]clientv3.Op, 0, len(empty)+1)
	for _, key := range empty {
		reads = append(reads, clientv3.OpGet(key))
	}
	sealKey := devicePolicyTargetSealKey(keys)
	reads = append(reads, clientv3.OpGet(sealKey))
	rows, err := s.readAuthorizedWorkRanges(ctx, target, keys, pins, reads)
	if err != nil {
		return nil, nil, err
	}
	if _, valid := decodeDevicePolicyTargetOwner(oneWorkListRow(rows[len(empty)]), scope); !valid {
		return nil, nil, ErrDevicePolicyTargetOccupied
	}
	if current := oneWorkListRow(rows[0]); current != nil && (len(sources) != 0 || expected != nil) {
		local, checks, err := s.pinIndependentPFSourceBasis(ctx, target, scope, current, sources)
		if err != nil {
			return nil, nil, err
		}
		if expected != nil && (!reflect.DeepEqual(expected.Program, local.preparation.Program) ||
			!reflect.DeepEqual(expected.Installation, local.receipt)) {
			return nil, nil, controller.ErrPlanConflict
		}
		return append(pins, checks...), &local, nil
	}
	if expected != nil {
		return nil, nil, controller.ErrPlanConflict
	}
	for i, key := range empty {
		if oneWorkListRow(rows[i]) != nil {
			return nil, nil, ErrDevicePolicyTargetOccupied
		}
		pins = append(pins, recordCondition(key, nil))
	}
	return pins, nil, nil
}

func (s *Store) pinIndependentPFSourceBasis(ctx context.Context, target controller.AtomicCommit, scope domain.NodeRecoveryScope,
	current *mvccpb.KeyValue, sources []domain.OPNsensePolicySource,
) (independentPFBasis, []clientv3.Cmp, error) {
	var empty independentPFBasis
	keys := keysFor(s.root, target, 0, "")
	state, err := s.readAuthorityScope(ctx, target, keys, nil, false)
	if err != nil {
		return empty, nil, err
	}
	if state.currentKV == nil || state.currentKV.ModRevision != current.ModRevision || !state.currentPublished {
		return empty, nil, controller.ErrRevisionConflict
	}
	inputs, checks, err := s.readCompilationScope(ctx, target, keys, state.current.Revision)
	if err != nil {
		return empty, nil, err
	}
	var local compiler.OPNsensePolicyCapabilities
	if !s.devicePolicyMatchesActivePublication(ctx, target, state, inputs) ||
		json.Unmarshal(inputs.Capabilities.Content, &local) != nil || !compiler.ValidOPNsensePolicyPreparation(local.Preparation) {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	for _, source := range sources {
		if slices.ContainsFunc(local.Preparation.Program.Model.Sources, func(bound domain.OPNsensePolicySource) bool {
			return compiler.OPNsensePolicySourcesOverlap(bound, source)
		}) {
			// The selected role was already authorized by the topology path
			// request. Never disclose the competing device or its policy.
			return empty, nil, controller.RejectCompilation(compiler.CompileDiagnostic{
				Code: "ownership-conflict", NodeID: scope.NodeID, Field: "source." + source.SubjectID,
			})
		}
	}
	unconfirmed := controller.RejectCompilation(compiler.CompileDiagnostic{
		Code: "native-preparation-required", NodeID: scope.NodeID, Field: "capabilities.nativePredecessor",
	})
	scoped, err := s.enrolledOPNsensePolicyStore(ctx, scope, target.ResourceID, "", false)
	if err != nil {
		return empty, nil, err
	}
	_, watermark := opnsenseReceiptKeys(s.root, scope, "")
	checks = append(checks, recordCondition(keys.current, current))
	templateKey := inputGenerationKey(inputsKey(keys), 1)
	reply, err := scoped.txn(ctx).If(checks...).Then(clientv3.OpGet(watermark), clientv3.OpGet(templateKey)).Commit()
	if err != nil || !reply.Succeeded {
		return empty, nil, controller.ErrRevisionConflict
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	receipt, verified := decodeOPNsenseReceipt(rows[0], scoped.writer.head, scope)
	permit := receipt.Installation.Permit
	if !verified || permit.ReleaseResourceID != target.ResourceID || permit.ReleaseWorkID != state.current.WorkID ||
		permit.TargetRevision != state.current.Revision || permit.InputGeneration != inputs.Generation {
		return empty, nil, unconfirmed
	}
	history, err := scoped.opnsenseReceiptHistory(ctx, permit, rows[0], watermark)
	if err != nil {
		return empty, nil, unconfirmed
	}
	released, err := scoped.pinRoutedRelease(ctx, opnsensePublicationKeys(s.root, permit), permit.TargetRevision,
		permit.InputGeneration, scope.TenantID, target.ResourceID, permit.ReleaseWorkID, permit.PlanHash, permit.ArtifactDigest)
	if err != nil {
		return empty, nil, unconfirmed
	}
	native, err := compiler.ProjectOPNsenseRouteArtifact(released.raw, scope.TenantID, scope.NodeID, scope.NamespaceID, permit.PlanHash)
	if err != nil || native.Plan.Policy == nil || !reflect.DeepEqual(*native.Plan.Policy, local.Preparation) {
		return empty, nil, unconfirmed
	}
	baseline, err := decodeCompilationInputs(rows[1], scope.TenantID, target.ResourceID)
	var template compiler.OPNsensePolicyCapabilities
	if err != nil || json.Unmarshal(baseline.Capabilities.Content, &template) != nil ||
		!compiler.ValidOPNsensePolicyPreparation(template.Preparation) {
		return empty, nil, unconfirmed
	}
	checks = append(checks, history, recordCondition(watermark, rows[0]), recordCondition(templateKey, rows[1]))
	checks = append(checks, scoped.enrollment.guards...)
	checks = append(checks, released.conditions...)
	return independentPFBasis{local.Preparation, receipt, template.Preparation}, uniqueDevicePolicyGuards(checks), nil
}

// A sealed target can be used by its resource or an authorized v3 mixed
// publication claiming that same untouched native workspace.
func (s *Store) guardDevicePolicyTargetsInRelease(ctx context.Context, request controller.AtomicCommit, inputs domain.CompilationInputs, artifact []byte, meshNative []domain.NodeRecoveryScope) ([]clientv3.Cmp, error) {
	if scope, known := compiler.PolicyPreparationScope(inputs); known {
		guards, matches, err := s.pinDevicePolicyTargetOwner(ctx, request, scope)
		if err == nil && !matches {
			err = ErrDevicePolicyTargetOccupied
		}
		return guards, err
	}
	keys := keysFor(s.root, request, 0, "")
	prefix := devicePolicyTargetNodesPrefix(s.root, request.TenantID)
	reply, err := s.txn(ctx).If(s.authConditions(keys, request.AuthorizationFence)...).Then(
		clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), catalogRangeRead(prefix),
	).Commit()
	if err != nil || reply == nil || reply.Header == nil || reply.Header.Revision <= 0 || reply.Header.Revision == math.MaxInt64 {
		return nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return nil, controller.ErrAuthorizationChanged
	}
	if len(reply.Responses) != 3 {
		return nil, controller.ErrOutcomeUnknown
	}
	auth, err := transactionReads(reply.Responses[:2], 2)
	if err != nil || !validFence(auth[0], auth[1], request) {
		return nil, controller.ErrAuthorizationChanged
	}
	var total int
	owners, err := catalogRangeRows(reply.Responses[2].GetResponseRange(), &total)
	if err != nil {
		return nil, err
	}
	if len(owners) != 0 {
		scopes, err := releaseTargetScopes(artifact, request.TenantID)
		if err != nil {
			return nil, controller.ErrOutcomeUnknown
		}
		for path, row := range owners {
			var owner devicePolicyTargetOwner
			if decode(row.Value, &owner) != nil || owner.Scope.TenantID != request.TenantID || devicePolicyTargetNodeKey(s.root, owner.Scope) != path {
				return nil, controller.ErrOutcomeUnknown
			}
			if _, verified := decodeDevicePolicyTargetOwner(row, owner.Scope); !verified {
				return nil, controller.ErrOutcomeUnknown
			}
			if owner.ResourceID != request.ResourceID && scopes[owner.Scope] &&
				!slices.Contains(meshNative, owner.Scope) {
				return nil, ErrDevicePolicyTargetOccupied
			}
		}
	}
	return []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(prefix), "<", reply.Header.Revision+1).WithPrefix()}, nil
}

func releaseTargetScopes(artifact []byte, tenant string) (map[domain.NodeRecoveryScope]bool, error) {
	var decoded any
	if err := json.Unmarshal(artifact, &decoded); err != nil {
		return nil, err
	}
	if plan, ok := decoded.(map[string]any); ok && plan["schemaVersion"] == compiler.MixedRoutePlanSchemaV3 {
		// MeshReservationScopes has already verified this artifact. The
		// retirement proof authorizes the OpenWrt predecessor, and its old
		// PF scope is historical. Still scan every actual native program.
		openWrt, _ := plan["openWrt"].([]any)
		for _, node := range openWrt {
			if native, ok := node.(map[string]any); ok {
				delete(native, "pfRetirement")
			}
		}
	}
	scopes := map[domain.NodeRecoveryScope]bool{}
	collectReleaseTargetScopes(decoded, tenant, scopes)
	return scopes, nil
}

// Every native program carries its execution node and namespace together.
// Collect exact pairs without mistaking asymmetric path references for
// permission to deploy a separate program on that node.
func collectReleaseTargetScopes(value any, tenant string, scopes map[domain.NodeRecoveryScope]bool) {
	switch current := value.(type) {
	case map[string]any:
		var node, namespace string
		for key, field := range current {
			switch strings.ReplaceAll(strings.ToLower(key), "_", "") {
			case "nodeid":
				node, _ = field.(string)
			case "namespaceid":
				namespace, _ = field.(string)
			}
			collectReleaseTargetScopes(field, tenant, scopes)
		}
		if sandboxNodeID(node) && sandboxNodeID(namespace) {
			scopes[domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: namespace}] = true
		}
	case []any:
		for _, field := range current {
			collectReleaseTargetScopes(field, tenant, scopes)
		}
	}
}
