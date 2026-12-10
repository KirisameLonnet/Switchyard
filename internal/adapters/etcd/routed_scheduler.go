package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

type RoutedResourceScope struct {
	TenantID   string `json:"tenantId"`
	ResourceID string `json:"resourceId"`
}

func (scope RoutedResourceScope) Valid() bool {
	return sandboxNodeID(scope.TenantID) && sandboxNodeID(scope.ResourceID)
}

type RoutedScheduleObservation struct {
	StoreRevision int64
	Unfinished    int
	Blocked       int
	stageWakeKeys []string
}

var ErrRoutedSchedule = errors.New("published routed work could not be reconciled")

// ListMeshRoutedResources discovers publications from native reservations
// written in the same transaction as Work. Prepared or abandoned drafts have
// no reservation and therefore never reach the coordinator.
func (s *Store) ListMeshRoutedResources(ctx context.Context) ([]RoutedResourceScope, error) {
	prefix := s.root + "/mesh-routing-owner/"
	reply, err := s.txn(ctx).Then(catalogRangeRead(prefix)).Commit()
	if err != nil || reply == nil || len(reply.Responses) != 1 {
		return nil, ErrRoutedSchedule
	}
	var total int
	owners, err := catalogRangeRows(reply.Responses[0].GetResponseRange(), &total)
	if err != nil {
		return nil, err
	}
	seen := make(map[RoutedResourceScope]bool)
	var scopes []RoutedResourceScope
	for key, row := range owners {
		suffix, inside := strings.CutPrefix(key, prefix)
		nodeKey, namespaceKey, separated := strings.Cut(suffix, "/")
		node, nodeOK := canonicalCatalogComponent(nodeKey)
		namespace, namespaceOK := canonicalCatalogComponent(namespaceKey)
		tenantKey, resourceKey, ownerOK := strings.Cut(string(row.Value), ".")
		tenant, tenantOK := canonicalCatalogComponent(tenantKey)
		resource, resourceOK := canonicalCatalogComponent(resourceKey)
		scope := RoutedResourceScope{TenantID: tenant, ResourceID: resource}
		if !inside || !separated || !nodeOK || !namespaceOK || !sandboxNodeID(node) || !sandboxNodeID(namespace) ||
			!ownerOK || !tenantOK || !resourceOK || !scope.Valid() || !immutableKV(row) || !durableAuthRecord(row, 1024) {
			return nil, ErrRoutedSchedule
		}
		if !seen[scope] {
			seen[scope] = true
			scopes = append(scopes, scope)
		}
	}
	slices.SortFunc(scopes, func(a, b RoutedResourceScope) int {
		if tenant := strings.Compare(a.TenantID, b.TenantID); tenant != 0 {
			return tenant
		}
		return strings.Compare(a.ResourceID, b.ResourceID)
	})
	return scopes, nil
}

type routedDeploymentTarget struct {
	work            workRecord
	inputGeneration uint64
	plans           []compiler.LinuxHostNativePlan
	pfPlans         []compiler.OPNsenseNativePlan
	openWrtPolicy   *compiler.OpenWrtPolicyCapabilities
	stagedScopes    []compiler.StagedRouteStep
	binding         *compiler.RoleBindingCompilation
}

func (s *Store) ReconcileRoutedResource(ctx context.Context, scope RoutedResourceScope) (RoutedScheduleObservation, error) {
	if s == nil || s.writer == nil || ctx == nil || !scope.Valid() {
		return RoutedScheduleObservation{}, ErrRoutedSchedule
	}
	target, at, err := s.readRoutedDeploymentTarget(ctx, scope)
	result := RoutedScheduleObservation{StoreRevision: at}
	if err != nil {
		return result, err
	}
	for _, plan := range target.plans {
		confirmed, err := s.reconcileRoutedScope(ctx, target, plan.Program)
		if !confirmed {
			result.Unfinished++
		}
		if err != nil {
			result.Blocked++
		}
	}
	for _, plan := range target.pfPlans {
		confirmed, err := s.reconcileOPNsenseScope(ctx, target, plan)
		if !confirmed {
			result.Unfinished++
		}
		if err != nil {
			result.Blocked++
		}
	}
	if target.openWrtPolicy != nil {
		confirmed, err := s.reconcileOpenWrtPolicy(ctx, target, *target.openWrtPolicy)
		if !confirmed {
			result.Unfinished++
		}
		if err != nil {
			result.Blocked++
		}
	}
	if len(target.stagedScopes) == 0 {
		return result, nil
	}
	staged, err := s.enrolledStageSigners(ctx, scope.TenantID, stagedActivationScopes(target.stagedScopes), false)
	if err != nil {
		result.Unfinished += len(target.stagedScopes)
		result.Blocked += len(target.stagedScopes)
		return result, nil
	}
	for _, activation := range target.stagedScopes {
		confirmed, wakeKeys, err := staged.reconcileRouteStages(ctx, target, activation)
		if remaining := maxRouteStageWakeKeys - len(result.stageWakeKeys); remaining > 0 {
			result.stageWakeKeys = append(result.stageWakeKeys, wakeKeys[:min(remaining, len(wakeKeys))]...)
		}
		if !confirmed {
			result.Unfinished++
		}
		if err != nil {
			result.Blocked++
		}
	}
	if result.Unfinished == 0 {
		result.stageWakeKeys = nil
	}
	return result, nil
}

func (s *Store) WaitRoutedResource(ctx context.Context, scope RoutedResourceScope, after int64) error {
	if s == nil || s.writer == nil || !scope.Valid() {
		return ErrRoutedSchedule
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.ResourceID}, 0, "")
	return waitExactRoutedKey(ctx, s.client, keys.current, after)
}

func (s *Store) readRoutedDeploymentTarget(ctx context.Context, scope RoutedResourceScope) (routedDeploymentTarget, int64, error) {
	var empty routedDeploymentTarget
	request := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.ResourceID}
	key := keysFor(s.root, request, 0, "").current
	snapshot, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return empty, 0, err
	}
	at := snapshot.Header.Revision
	rows, err := transactionReads(snapshot.Responses, 1)
	if err != nil {
		return empty, at, ErrRoutedSchedule
	}
	pointer := rows[0]
	if pointer == nil {
		return empty, at, nil
	}
	current, err := readCurrent(pointer)
	if err != nil || !durableAuthRecord(pointer, 8<<10) {
		return empty, at, ErrRoutedSchedule
	}
	keys := keysFor(s.root, request, current.Revision, current.WorkID)
	names := historyKeys(keys)
	proof, err := s.txn(ctx).If(recordCondition(key, pointer)).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !proof.Succeeded {
		return empty, at, ErrRoutedSchedule
	}
	history, err := transactionReads(proof.Responses, len(names))
	if err != nil || verifyHistory(history, scope.TenantID, scope.ResourceID, current.Revision, current.WorkID, current.Digest, "") != nil ||
		history[1].CreateRevision != pointer.ModRevision {
		return empty, at, ErrRoutedSchedule
	}
	var work workRecord
	if decode(history[1].Value, &work) != nil {
		return empty, at, ErrRoutedSchedule
	}
	if work.PlanHash == "" {
		return empty, at, nil
	}
	release, valid := readPublication(history[3], work.TenantID, work.ResourceID, work.WorkID, work.Revision, work.PlanHash, work.ArtifactDigest)
	if !valid {
		return empty, at, ErrRoutedSchedule
	}
	artifact, valid := s.releaseBytes(ctx, release)
	var format struct {
		SchemaVersion string                  `json:"schemaVersion"`
		Inputs        domain.SnapshotManifest `json:"inputs"`
	}
	if !valid || json.Unmarshal(artifact, &format) != nil {
		return empty, at, ErrRoutedSchedule
	}
	target := routedDeploymentTarget{work: work, inputGeneration: release.InputGeneration}
	switch format.SchemaVersion {
	case compiler.EgressTargetReleaseSchema:
		target, err := compiler.VerifyEgressTargetRelease(artifact, work.TenantID, work.ResourceID, work.PlanHash)
		if err != nil || target.Revision != current.Revision || target.Reference().Digest != current.Digest || target.Resolved.Intent.Input.Generation != release.InputGeneration {
			return empty, at, ErrRoutedSchedule
		}
		return empty, at, nil
	case compiler.ObjectLibraryReleaseSchema:
		library, err := compiler.VerifyObjectLibraryRelease(artifact, work.TenantID, work.ResourceID, work.PlanHash)
		if err != nil || library.Revision != current.Revision || library.Reference().Digest != current.Digest || library.Source == nil || library.Source.Version != compiler.ObjectLibrarySourcesSnapshotVersion(work.ResourceID, release.InputGeneration) {
			return empty, at, ErrRoutedSchedule
		}
		return empty, at, nil
	case compiler.MixedRoutePlanSchemaV2, compiler.MixedRoutePlanSchemaV3, compiler.LinuxDevicePolicyPlanSchema,
		compiler.LinuxDevicePolicySelectorPlanSchema:
		target.stagedScopes, err = compiler.StagedRouteReleaseActivations(artifact, work.TenantID, work.PlanHash)
	case compiler.MixedRoutePlanSchema:
		target.plans, target.pfPlans, err = compiler.MixedRouteReleasePlans(artifact, work.TenantID, work.PlanHash)
	case compiler.OPNsenseRoutePlanSchema, compiler.OPNsensePolicyReleaseSchema:
		target.pfPlans, err = compiler.OPNsenseRouteReleasePlans(artifact, work.TenantID, work.PlanHash)
	case compiler.OpenWrtBlockReleaseSchema:
		return empty, at, nil
	case compiler.OpenWrtPolicyReleaseSchema:
		policy, err := compiler.VerifyOpenWrtPolicyRelease(artifact, work.TenantID, work.PlanHash)
		if err != nil {
			return empty, at, ErrRoutedSchedule
		}
		target.openWrtPolicy = &policy.NativePlan
	case compiler.OpenWrtRoutedReleaseSchema:
		if _, err := compiler.VerifyOpenWrtRoutedRelease(artifact, work.TenantID, work.PlanHash); err != nil {
			return empty, at, ErrRoutedSchedule
		}
		return empty, at, nil
	case compiler.RoleBindingReleaseSchema:
		var binding compiler.RoleBindingCompilation
		binding, err = compiler.VerifyRoleBindingRelease(artifact, work.TenantID, work.ResourceID, work.PlanHash)
		if err == nil {
			target.binding = &binding
		}
	default:
		switch {
		case compiler.IsLinuxHostPlan(format.SchemaVersion):
			target.plans, err = compiler.LinuxHostReleasePlans(artifact, work.TenantID, work.PlanHash)
		case format.SchemaVersion == "" && (format.Inputs.CompilerVersion == compiler.LinuxBlockReleaseCompiler || format.Inputs.CompilerVersion == compiler.LinuxScopedBlockReleaseCompiler):
			return empty, at, nil
		default:
			return empty, at, ErrRoutedSchedule
		}
	}
	if err != nil || len(target.plans)+len(target.pfPlans)+len(target.stagedScopes) > maxRecoveryScopes {
		return empty, at, ErrRoutedSchedule
	}
	return target, at, nil
}

func (s *Store) reconcileRoutedScope(ctx context.Context, target routedDeploymentTarget, program domain.LinuxRoutedProgram) (bool, error) {
	work, head := target.work, s.writer.head
	p := domain.RoutedPlanPermit{TenantID: work.TenantID, NodeID: program.NodeID, NamespaceID: program.NamespaceID,
		ScopedOperation: true, AuthorityEpoch: head.Epoch, AuthorityGeneration: head.Generation, NodeFence: 1, ReleaseResourceID: work.ResourceID,
		ReleaseWorkID: work.WorkID, TargetRevision: work.Revision, InputGeneration: target.inputGeneration, PlanHash: work.PlanHash,
		ArtifactDigest: work.ArtifactDigest, Leases: programRoutedLeases(program)}
	signer, allowed := head.routedSigner(p.RecoveryScope())
	if !allowed {
		return false, ErrRoutedSchedule
	}
	key, _ := routedKeys(s.root, p.TenantID, p.NodeID, p.NamespaceID, "")
	_, watermarkKey := routedReceiptKeys(s.root, p)
	conflictKey := routedConflictKey(s.root, p.RecoveryScope())
	snapshot, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(watermarkKey), clientv3.OpGet(conflictKey)).Commit()
	if err != nil {
		return false, err
	}
	rows, err := transactionReads(snapshot.Responses, 3)
	if err != nil {
		return false, ErrRoutedSchedule
	}
	current, watermark, conflict := rows[0], rows[1], rows[2]
	guards := []clientv3.Cmp{recordCondition(key, current), recordCondition(watermarkKey, watermark), recordCondition(conflictKey, conflict)}
	if current == nil && watermark != nil || watermark == nil && conflict != nil {
		return false, ErrRoutedSchedule
	}
	now := time.Now()
	if current != nil {
		previous, valid := decodeRoutedRecord(current, p.TenantID, p.NodeID, p.NamespaceID)
		old := previous.Permit
		if !valid || old.AuthorityEpoch != p.AuthorityEpoch || old.AuthorityGeneration != p.AuthorityGeneration ||
			old.ReleaseResourceID != p.ReleaseResourceID || old.TargetRevision > p.TargetRevision || old.NodeFence == math.MaxUint64 {
			return false, ErrRoutedSchedule
		}
		confirmed, priorTargetConfirmed := false, false
		if watermark != nil {
			var observed domain.SignedRoutedInstallation
			if !durableAuthRecord(watermark, maxRoutedReceipt) || decode(watermark.Value, &observed) != nil ||
				observed.Verify(head.AuthorityID, signer) != nil {
				return false, ErrRoutedSchedule
			}
			installed := observed.Installation.Permit
			if installed.AuthorityEpoch != old.AuthorityEpoch || installed.AuthorityGeneration != old.AuthorityGeneration ||
				installed.ReleaseResourceID != old.ReleaseResourceID || installed.TargetRevision > old.TargetRevision || installed.NodeFence > old.NodeFence {
				return false, ErrRoutedSchedule
			}
			if conflict != nil {
				if _, valid := s.routedConflictForWatermark(conflict, watermark, observed); !valid {
					return false, ErrRoutedSchedule
				}
			}
			sameFence := installed.NodeFence == old.NodeFence
			if sameFence || old.TargetRevision < p.TargetRevision && installed.TargetRevision == old.TargetRevision {
				if !installed.MatchesRenewal(old) || sameFence && watermark.ModRevision <= current.ModRevision ||
					!sameFence && watermark.ModRevision >= current.ModRevision {
					return false, ErrRoutedSchedule
				}
				proofKey, _ := routedReceiptKeys(s.root, installed)
				proof, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(proofKey)).Commit()
				if err != nil || !proof.Succeeded {
					return false, ErrRoutedSchedule
				}
				read, err := transactionReads(proof.Responses, 1)
				if err != nil || !sameDurableAssignment(watermark, read[0]) {
					return false, ErrRoutedSchedule
				}
				guards = append(guards, recordCondition(proofKey, read[0]))
				confirmed, priorTargetConfirmed = sameFence, true
			}
		}
		p.NodeFence = old.NodeFence + 1
		if old.TargetRevision == p.TargetRevision {
			if old.ReleaseWorkID != p.ReleaseWorkID || old.PlanHash != p.PlanHash || old.ArtifactDigest != p.ArtifactDigest || old.InputGeneration != p.InputGeneration {
				return false, ErrRoutedSchedule
			}
			if confirmed && conflict == nil {
				return true, nil
			}
			if !confirmed && currentRoutedPermit(old, head, now) {
				return false, nil
			}
			p.ExpectedCurrentRevision = old.ExpectedCurrentRevision
		} else if priorTargetConfirmed {
			p.ExpectedCurrentRevision = old.TargetRevision
		} else {
			return false, ErrRoutedSchedule
		}
	}
	p.ExpiresAt = now.Add(90 * time.Second).UTC().Format(time.RFC3339)
	p.OperationID = "routed-auto-" + digestBytes([]byte(strings.Join([]string{
		p.AuthorityEpoch, key, p.ReleaseWorkID, strconv.FormatUint(p.NodeFence, 10),
	}, "\x00")))
	observability.OperationID(ctx, p.OperationID)
	err = s.issueRoutedPlan(ctx, p, guards)
	if errors.Is(err, ErrRoutedDependency) {
		return false, nil
	}
	return false, err
}
