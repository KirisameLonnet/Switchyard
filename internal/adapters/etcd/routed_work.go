package etcd

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type routedWorkScope struct {
	domain.NodeRecoveryScope
	platform  compiler.RoutePlatform
	stage     *domain.RouteStageIdentity
	watermark string
	previous  string
	pending   string
	conflict  string
	readiness string
	readyRow  int
	row       int
}

func routedWorkScopes(raw []byte, format string, work workRecord) ([]routedWorkScope, error) {
	var scopes []routedWorkScope
	add := func(node, namespace string, platform compiler.RoutePlatform) {
		scopes = append(scopes, routedWorkScope{
			NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: work.TenantID, NodeID: node, NamespaceID: namespace},
			platform:          platform,
		})
	}
	switch format {
	case compiler.PFContinuationLocalReleaseSchema:
		local, err := compiler.VerifyPFContinuationLocalRelease(raw, work.TenantID, work.ResourceID, work.PlanHash)
		if err != nil || local.Revision != work.Revision {
			return nil, compiler.ErrInvalidPlan
		}
		step, err := compiler.PFContinuationOperation(local.Projection, domain.ActivateIngress)
		if err != nil {
			return nil, err
		}
		id := step.Local.Identity(work.TenantID)
		scopes = append(scopes, routedWorkScope{NodeRecoveryScope: id.Scope, platform: step.Local.Scope.Platform, stage: &id})
	case compiler.MixedRoutePlanSchemaV2, compiler.MixedRoutePlanSchemaV3, compiler.LinuxDevicePolicyPlanSchema,
		compiler.LinuxDevicePolicySelectorPlanSchema:
		stages, err := compiler.StagedRouteReleaseActivations(raw, work.TenantID, work.PlanHash)
		if err != nil {
			return nil, err
		}
		for _, stage := range stages {
			id := stage.Identity(work.TenantID)
			scopes = append(scopes, routedWorkScope{NodeRecoveryScope: id.Scope, platform: stage.Scope.Platform, stage: &id})
		}
	case compiler.MixedRoutePlanSchema:
		linux, pf, err := compiler.MixedRouteReleasePlans(raw, work.TenantID, work.PlanHash)
		if err != nil {
			return nil, err
		}
		for _, plan := range linux {
			add(plan.Program.NodeID, plan.Program.NamespaceID, compiler.RoutePlatformLinux)
		}
		for _, plan := range pf {
			add(plan.NodeID, plan.NamespaceID, compiler.RoutePlatformOPNsense)
		}
		slices.SortFunc(scopes, func(a, b routedWorkScope) int {
			if a.NodeID != b.NodeID {
				return strings.Compare(a.NodeID, b.NodeID)
			}
			return strings.Compare(a.NamespaceID, b.NamespaceID)
		})
	case compiler.OPNsenseRoutePlanSchema, compiler.OPNsensePolicyReleaseSchema:
		pf, err := compiler.OPNsenseRouteReleaseScopes(raw, work.TenantID, work.PlanHash)
		if err != nil {
			return nil, err
		}
		for _, scope := range pf {
			add(scope.NodeID, scope.NamespaceID, compiler.RoutePlatformOPNsense)
		}
	case compiler.OpenWrtBlockReleaseSchema:
		openwrt, err := compiler.OpenWrtBlockReleaseScopes(raw, work.TenantID, work.PlanHash)
		if err != nil {
			return nil, err
		}
		for _, scope := range openwrt {
			add(scope.NodeID, scope.NamespaceID, compiler.RoutePlatformOpenWrt)
		}
	case compiler.OpenWrtPolicyReleaseSchema:
		policy, err := compiler.VerifyOpenWrtPolicyRelease(raw, work.TenantID, work.PlanHash)
		if err != nil {
			return nil, err
		}
		add(policy.NativePlan.Model.NodeID, policy.NativePlan.Model.NamespaceID, compiler.RoutePlatformOpenWrt)
	case compiler.OpenWrtRoutedReleaseSchema:
		routed, err := compiler.VerifyOpenWrtRoutedRelease(raw, work.TenantID, work.PlanHash)
		if err != nil {
			return nil, err
		}
		capability := routed.NativePlan.Capability
		add(capability.NodeID, capability.NamespaceID, compiler.RoutePlatformOpenWrt)
	default:
		linux, err := compiler.LinuxHostReleaseScopes(raw, work.TenantID, work.PlanHash)
		if err != nil {
			return nil, err
		}
		for _, scope := range linux {
			add(scope.NodeID, scope.NamespaceID, compiler.RoutePlatformLinux)
		}
	}
	return scopes, nil
}

func (s *Store) lookupRoutedWork(ctx context.Context, request controller.AtomicWorkRead, keys commitKeys, authScope controller.AtomicCommit,
	work workRecord, publicationKV *mvccpb.KeyValue, artifact []byte,
) (*domain.RoutedWorkStatus, error) {
	if publicationKV == nil {
		return nil, nil
	}
	if len(artifact) == 0 {
		return nil, controller.ErrOutcomeUnknown
	}
	var format struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(artifact, &format) != nil {
		return nil, nil
	}
	unknown := &domain.RoutedWorkStatus{Phase: domain.RoutedInstallUnknown}
	localContinuation := format.SchemaVersion == compiler.PFContinuationLocalReleaseSchema
	staged := localContinuation || compiler.IsStagedRoutePlan(format.SchemaVersion)
	if !localContinuation && !compiler.IsLinuxHostPlan(format.SchemaVersion) && format.SchemaVersion != compiler.OPNsenseRoutePlanSchema && format.SchemaVersion != compiler.OPNsensePolicyReleaseSchema &&
		format.SchemaVersion != compiler.MixedRoutePlanSchema && !compiler.IsStagedRoutePlan(format.SchemaVersion) &&
		format.SchemaVersion != compiler.OpenWrtBlockReleaseSchema && format.SchemaVersion != compiler.OpenWrtRoutedReleaseSchema && format.SchemaVersion != compiler.OpenWrtPolicyReleaseSchema {
		return nil, nil
	}
	scopes, err := routedWorkScopes(artifact, format.SchemaVersion, work)
	if err != nil || s.writer == nil || len(scopes) == 0 || len(scopes) > maxRecoveryScopes {
		return unknown, nil
	}
	if staged {
		stages := make([]compiler.StagedRouteScope, 0, len(scopes))
		for _, scope := range scopes {
			stages = append(stages, stageProjectionScope(scope.NodeRecoveryScope, string(scope.platform)))
		}
		scoped, err := s.enrolledStageSigners(ctx, work.TenantID, stages, true)
		if err != nil {
			return unknown, nil
		}
		s = scoped
	}

	conditions := append(s.authConditions(keys, request.AuthorizationFence), recordCondition(releaseKey(keys), publicationKV))
	ops := []clientv3.Op{clientv3.OpGet(keys.current)}
	for i := range scopes {
		scope := &scopes[i]
		scope.row = len(ops)
		switch {
		case scope.stage != nil:
			scope.watermark = routeStageConfirmedKey(s.root, scope.NodeRecoveryScope)
			scope.pending = routeStagePermitKey(s.root, *scope.stage)
		case scope.platform == compiler.RoutePlatformOPNsense:
			_, scope.watermark = opnsenseReceiptKeys(s.root, scope.NodeRecoveryScope, "")
			scope.conflict = opnsenseConflictKey(s.root, scope.NodeRecoveryScope, s.writer.head.Epoch)
			scope.readiness = opnsenseReadinessKey(s.root, scope.NodeRecoveryScope, s.writer.head.Epoch)
		case scope.platform == compiler.RoutePlatformOpenWrt:
			_, scope.watermark = openWrtBlockReceiptKeys(s.root, scope.NodeRecoveryScope, "")
			if format.SchemaVersion == compiler.OpenWrtPolicyReleaseSchema {
				_, scope.watermark = openWrtRoutedReceiptKeys(s.root, scope.NodeRecoveryScope, "")
				scope.readiness = openWrtPolicyReadinessKey(s.root, scope.NodeRecoveryScope, s.writer.head.Epoch)
			}
			if format.SchemaVersion == compiler.OpenWrtRoutedReleaseSchema {
				scope.previous = scope.watermark
				_, scope.watermark = openWrtRoutedReceiptKeys(s.root, scope.NodeRecoveryScope, "")
			}
		default:
			_, scope.watermark = routedReceiptKeys(s.root, domain.RoutedPlanPermit{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID})
			scope.conflict = routedConflictKey(s.root, scope.NodeRecoveryScope)
		}
		ops = append(ops, clientv3.OpGet(scope.watermark))
		if scope.previous != "" {
			ops = append(ops, clientv3.OpGet(scope.previous))
		}
		if scope.pending != "" {
			ops = append(ops, clientv3.OpGet(scope.pending))
		}
		if scope.conflict != "" {
			ops = append(ops, clientv3.OpGet(scope.conflict))
		}
		if scope.readiness != "" {
			scope.readyRow = len(ops)
			ops = append(ops, clientv3.OpGet(scope.readiness))
		}
	}
	rows, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, ops)
	if err != nil {
		return nil, err
	}
	// A replacement keeps the previous activation watermark. Read native
	// observations and conflicts for the generation it actually installed.
	type stageRead struct{ conflict, sample int }
	stageReads := make(map[int]stageRead)
	var nativeReads []clientv3.Op
	for i := range scopes {
		scope := &scopes[i]
		if scope.stage == nil {
			continue
		}
		target, fence := *scope.stage, uint64(1)
		watermark := rows[scope.row]
		hasActivation := false
		if proof, valid := s.readWorkRouteStage(ctx, watermark); valid && proof.Receipt.Permit.Target.Scope == scope.NodeRecoveryScope &&
			proof.Receipt.Permit.Target.Stage == domain.ActivateIngress && proof.Receipt.Permit.Target.Platform == scope.stage.Platform {
			target, fence = proof.Receipt.Permit.Target, proof.Receipt.Permit.Assignment.Fence
			hasActivation = true
		}
		scope.conflict = routeStageConflictKey(s.root, target, fence)
		conditions = append(conditions, recordCondition(scope.watermark, watermark))
		read := stageRead{conflict: len(nativeReads), sample: -1}
		nativeReads = append(nativeReads, clientv3.OpGet(scope.conflict))
		if hasActivation {
			read.sample = len(nativeReads)
			nativeReads = append(nativeReads, clientv3.OpGet(routeStageObservationKey(s.root, target, fence)))
		}
		stageReads[i] = read
	}
	var nativeRows []*mvccpb.KeyValue
	if len(nativeReads) != 0 {
		nativeRows, err = s.readRoutedWorkState(ctx, keys, authScope, conditions, nativeReads)
		if err != nil {
			return nil, err
		}
	}
	if !durableAuthRecord(rows[0], 8<<10) {
		return unknown, nil
	}
	current, err := readCurrent(rows[0])
	if err != nil || current.Revision < work.Revision ||
		current.Revision == work.Revision && (current.WorkID != work.WorkID || rows[0].ModRevision != publicationKV.CreateRevision) {
		return unknown, nil
	}
	result := &domain.RoutedWorkStatus{Phase: domain.RoutedInstallAwaiting, DesiredRevision: current.Revision,
		Nodes: make([]domain.RoutedNodeStatus, len(scopes))}
	conditions = append(conditions, recordCondition(keys.current, rows[0]))
	var confirm []clientv3.Op
	type candidate struct {
		node, receipt, conflict int
		expectedWatermark       *mvccpb.KeyValue
		activeConflict          *mvccpb.KeyValue
	}
	var candidates []candidate
	for i, scope := range scopes {
		node := domain.RoutedNodeStatus{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Phase: domain.RoutedInstallAwaiting}
		nativeStore := s
		watermark := rows[scope.row]
		proofWatermark := watermark
		if scope.stage == nil {
			conditions = append(conditions, recordCondition(scope.watermark, watermark))
		}
		var pending, conflict *mvccpb.KeyValue
		conflictIndex := scope.row + 1
		if scope.pending != "" {
			pending = rows[conflictIndex]
			conditions = append(conditions, recordCondition(scope.pending, pending))
			conflictIndex++
		}
		if scope.conflict != "" {
			if scope.stage != nil {
				conflict = nativeRows[stageReads[i].conflict]
			} else {
				conflict = rows[conflictIndex]
			}
			conditions = append(conditions, recordCondition(scope.conflict, conflict))
		}
		var history string
		switch {
		case scope.stage != nil:
			history = s.stagedWorkReadback(ctx, &node, work, current.Revision, *scope.stage, watermark, pending, localContinuation)
			read := stageReads[i]
			if conflict == nil && read.sample >= 0 && node.Phase == domain.RoutedInstallConfirmed && work.Revision == current.Revision {
				s.readStagedNativeHealth(ctx, &node, nativeRows[read.sample], watermark)
			}
			if conflict != nil {
				proof, signed := s.readWorkRouteStage(ctx, watermark)
				observation, valid := readRouteStageConflict(conflict, watermark, proof, s.writer.head)
				if history != "" && signed && valid {
					node.Phase, node.ConflictReason = domain.RoutedInstallConflicted, observation.Observation.Reason
					candidates = append(candidates, candidate{node: i, receipt: len(confirm), conflict: len(confirm) + 1,
						expectedWatermark: watermark, activeConflict: conflict})
					confirm = append(confirm, clientv3.OpGet(history), clientv3.OpGet(routeStageConflictHistoryKey(scope.conflict, conflict.Value)))
				} else {
					node.Phase, node.ConfirmedRevision, node.ObservedDigest = domain.RoutedInstallUnknown, 0, ""
				}
				history = ""
			}
		case scope.platform == compiler.RoutePlatformOPNsense:
			if _, static := s.writer.head.routedSigner(scope.NodeRecoveryScope); !static && watermark != nil &&
				format.SchemaVersion == compiler.OPNsensePolicyReleaseSchema {
				if scoped, err := s.enrolledOPNsensePolicyStore(ctx, scope.NodeRecoveryScope, work.ResourceID, "", true); err == nil {
					nativeStore = scoped
					conditions = append(conditions, scoped.enrollment.guards...)
				}
			}
			history = nativeStore.opnsenseWorkReadback(&node, work, current.Revision, scope.NodeRecoveryScope, watermark)
			if conflict != nil {
				if history != "" && nativeStore.opnsenseWorkConflict(conflict, watermark, scope.NodeRecoveryScope) {
					node.Phase, node.ConflictReason = domain.RoutedInstallConflicted, domain.OPNsenseConflictGateway
					candidates = append(candidates, candidate{node: i, receipt: len(confirm), conflict: len(confirm) + 1,
						expectedWatermark: watermark, activeConflict: conflict})
					confirm = append(confirm, clientv3.OpGet(history), clientv3.OpGet(opnsenseConflictHistoryKey(scope.conflict, conflict.Value)))
				} else {
					node.Phase, node.ConfirmedRevision, node.ObservedDigest = domain.RoutedInstallUnknown, 0, ""
				}
				history = ""
			}
		case scope.platform == compiler.RoutePlatformOpenWrt && format.SchemaVersion == compiler.OpenWrtPolicyReleaseSchema:
			if watermark != nil {
				if _, static := s.writer.head.routedSigner(scope.NodeRecoveryScope); !static {
					if scoped, err := s.enrolledNativePolicyStore(ctx, scope.NodeRecoveryScope, work.ResourceID, "", domain.NodeEnrollmentOpenWrt, true); err == nil {
						nativeStore = scoped
						conditions = append(conditions, scoped.enrollment.guards...)
					}
				}
				history = nativeStore.openWrtRoutedWorkReadback(&node, work, current.Revision, scope.NodeRecoveryScope, watermark)
			}
		case scope.previous != "":
			if watermark != nil {
				history = s.openWrtRoutedWorkReadback(&node, work, current.Revision, scope.NodeRecoveryScope, watermark)
			} else {
				proofWatermark = rows[scope.row+1]
				conditions = append(conditions, recordCondition(scope.previous, proofWatermark))
				history = s.openWrtBlockWorkReadback(&node, work, current.Revision, scope.NodeRecoveryScope, proofWatermark)
			}
		case scope.platform == compiler.RoutePlatformOpenWrt:
			history = s.openWrtBlockWorkReadback(&node, work, current.Revision, scope.NodeRecoveryScope, watermark)
		case watermark != nil || conflict != nil:
			proof, valid := s.routedWorkReadback(work, current.Revision, scope.NodeRecoveryScope, watermark)
			node.Phase = domain.RoutedInstallUnknown
			var reason string
			if valid && conflict != nil {
				reason, valid = s.routedConflictForWatermark(conflict, watermark, proof)
			}
			if valid {
				p := proof.Installation.Permit
				node.ConfirmedRevision = p.TargetRevision
				node.ObservedDigest = digestBytes([]byte("switchyard.routed-readback.v1\x00" +
					proof.Installation.GuardDigest + proof.Installation.ClassifierDigest + proof.Installation.RouteDigest))
				switch {
				case reason != "":
					node.Phase, node.ConflictReason = domain.RoutedInstallConflicted, reason
				case p.TargetRevision == work.Revision:
					node.Phase = domain.RoutedInstallConfirmed
				case p.TargetRevision > work.Revision:
					node.Phase = domain.RoutedInstallSuperseded
				default:
					node.Phase = domain.RoutedInstallAwaiting
				}
				receipt, _ := routedReceiptKeys(s.root, p)
				check := candidate{node: i, receipt: len(confirm), conflict: -1, expectedWatermark: watermark}
				confirm = append(confirm, clientv3.OpGet(receipt))
				if conflict != nil {
					check.conflict = len(confirm)
					check.activeConflict = conflict
					confirm = append(confirm, clientv3.OpGet(routedConflictHistoryKey(scope.conflict, p.OperationID)))
				}
				candidates = append(candidates, check)
			}
		}
		if history != "" && node.Phase == domain.RoutedInstallConfirmed && work.Revision == current.Revision && scope.readiness != "" {
			ready := rows[scope.readyRow]
			nativeStore.readRoutedNativeHealth(&node, scope, work, watermark, ready)
			if nativeStore.enrollment != nil && !nativeStore.enrollment.connected() && node.NativeHealth == domain.RoleBindingHealthFresh {
				node.NativeHealth = domain.RoleBindingHealthStale
			}
		}
		if history != "" {
			candidates = append(candidates, candidate{node: i, receipt: len(confirm), conflict: -1, expectedWatermark: proofWatermark})
			confirm = append(confirm, clientv3.OpGet(history))
		}
		result.Nodes[i] = node
	}
	if len(confirm) != 0 {
		receiptRows, err := s.readRoutedWorkState(ctx, keys, authScope, conditions, confirm)
		if err != nil {
			return nil, err
		}
		for _, check := range candidates {
			if !sameDurableAssignment(check.expectedWatermark, receiptRows[check.receipt]) ||
				check.conflict >= 0 && !sameDurableAssignment(check.activeConflict, receiptRows[check.conflict]) {
				node := &result.Nodes[check.node]
				node.Phase, node.ConfirmedRevision, node.ObservedDigest, node.ConflictReason = domain.RoutedInstallUnknown, 0, "", ""
				node.NativeHealth, node.NativeObservedAt = "", ""
			}
		}
	}
	if staged && current.Revision == work.Revision {
		result.Stages, err = s.lookupRoutedStageProgress(ctx, keys, authScope, publicationKV, rows[0], work, artifact, localContinuation)
		if err != nil {
			return nil, err
		}
	}
	result.Phase = routedOverallPhase(result, work.Revision)
	return result, nil
}

func (s *Store) readStagedNativeHealth(ctx context.Context, node *domain.RoutedNodeStatus, sample, watermark *mvccpb.KeyValue) {
	node.NativeHealth = domain.RoleBindingHealthUnobserved
	if sample == nil {
		return
	}
	proof, valid := s.readWorkRouteStage(ctx, watermark)
	if !valid {
		return
	}
	current, err := readRouteStageObservation(sample, watermark, proof, s.writer.head)
	if err != nil {
		node.NativeHealth = domain.RoleBindingHealthUnknown
		return
	}
	node.NativeObservedAt = current.Observation.ObservedAt
	node.NativeHealth = domain.RoleBindingHealthStale
	if _, fresh := routeStageFreshness(node.NativeObservedAt, time.Now()); fresh {
		node.NativeHealth = domain.RoleBindingHealthFresh
	}
}

func (s *Store) readRoutedNativeHealth(node *domain.RoutedNodeStatus, scope routedWorkScope, work workRecord, watermark, ready *mvccpb.KeyValue) {
	node.NativeHealth = domain.RoleBindingHealthUnobserved
	if ready == nil || ready.ModRevision <= watermark.ModRevision {
		return
	}
	head := s.writer.head
	now := time.Now()
	var observed string
	var fresh, matched bool
	if scope.platform == compiler.RoutePlatformOpenWrt {
		o, valid := decodeOpenWrtPolicyReadiness(ready, head, scope.NodeRecoveryScope)
		if !valid || o.Permit.TargetRevision != work.Revision || o.Permit.ReleaseWorkID != work.WorkID || o.ReceiptDigest != digestBytes(watermark.Value) {
			return
		}
		observed, fresh, matched = o.ObservedAt, o.FreshAt(now), o.Matched
	} else {
		o, valid := decodeOPNsenseReadiness(ready, head, scope.NodeRecoveryScope)
		if !valid || o.Observation.Permit.TargetRevision != work.Revision || o.Observation.Permit.ReleaseWorkID != work.WorkID ||
			o.Observation.ReceiptDigest != digestBytes(watermark.Value) {
			return
		}
		observed, fresh, matched = o.Observation.ObservedAt, o.Observation.FreshAt(now), true
	}
	node.NativeObservedAt = observed
	switch {
	case !fresh:
		node.NativeHealth = domain.RoleBindingHealthStale
	case !matched:
		node.NativeHealth = domain.RoleBindingHealthUnknown
	default:
		node.NativeHealth = domain.RoleBindingHealthFresh
	}
}

func (s *Store) stagedWorkReadback(ctx context.Context, node *domain.RoutedNodeStatus, work workRecord, desired uint64,
	expected domain.RouteStageIdentity, watermark, pending *mvccpb.KeyValue, localContinuation bool,
) string {
	if watermark == nil {
		if pending != nil {
			record, valid := readRouteStageRecord(pending, s.writer.head)
			p := record.Permit
			release := p.Assignment.Release
			if localContinuation {
				release = p.Assignment.PFContinuation.LocalRelease
			}
			if !valid || p.Target != expected || release.ResourceID != work.ResourceID || release.Revision != work.Revision ||
				release.WorkID != work.WorkID || release.PlanHash != work.PlanHash || release.ArtifactDigest != work.ArtifactDigest ||
				p.AttemptFence > 1 || !p.ValidAt(time.Now()) {
				node.Phase = domain.RoutedInstallUnknown
			}
		}
		return ""
	}
	node.Phase = domain.RoutedInstallUnknown
	signed, ok := s.readWorkRouteStage(ctx, watermark)
	p := signed.Receipt.Permit
	release := p.Assignment.Release
	retainsPublic := !localContinuation && p.Assignment.PFContinuation != (domain.PFRouteContinuation{}) && p.Target.Platform == string(compiler.RoutePlatformOPNsense)
	retainsLocal := false
	if localContinuation && ok {
		release = p.Assignment.PFContinuation.LocalRelease
		if release == (domain.RouteStageRelease{}) {
			release, retainsLocal = s.stagedLocalWorkReadback(ctx, p)
			if !retainsLocal {
				node.Phase = domain.RoutedInstallAwaiting
				return ""
			}
		} else {
			signer, found := s.writer.head.routedSigner(expected.Scope)
			if !found || (domain.StagedPFLocalProof{Activation: signed}).Verify(p.Assignment, signer) != nil {
				return ""
			}
		}
	}
	if !ok || p.Target.Scope != expected.Scope || p.Target.Stage != domain.ActivateIngress ||
		p.Target.Platform != expected.Platform || p.Target.StepID != expected.StepID ||
		release.ResourceID != work.ResourceID || release.Revision > desired ||
		release.Revision == work.Revision && (!retainsPublic && !retainsLocal && p.Target != expected || release.WorkID != work.WorkID ||
			release.PlanHash != work.PlanHash || release.ArtifactDigest != work.ArtifactDigest) {
		return ""
	}
	node.ConfirmedRevision, node.ObservedDigest = release.Revision, signed.Receipt.ObservationDigest
	switch {
	case release.Revision == work.Revision:
		node.Phase = domain.RoutedInstallConfirmed
	case release.Revision > work.Revision:
		node.Phase = domain.RoutedInstallSuperseded
	default:
		node.Phase = domain.RoutedInstallAwaiting
	}
	return routeStageReceiptKey(s.root, expected.Scope, p.OperationID)
}

func (s *Store) routedWorkReadback(work workRecord, desired uint64, scope domain.NodeRecoveryScope, row *mvccpb.KeyValue) (domain.SignedRoutedInstallation, bool) {
	var proof domain.SignedRoutedInstallation
	signer, found := s.writer.head.routedSigner(scope)
	if !found || !durableAuthRecord(row, maxRoutedReceipt) || decode(row.Value, &proof) != nil ||
		proof.Verify(s.writer.head.AuthorityID, signer) != nil {
		return proof, false
	}
	p := proof.Installation.Permit
	if _, valid := routedPermitExpiry(p); !valid || p.AuthorityEpoch != s.writer.head.Epoch ||
		p.AuthorityGeneration != s.writer.head.Generation || p.ReleaseResourceID != work.ResourceID || p.TargetRevision > desired {
		return proof, false
	}
	return proof, p.TargetRevision != work.Revision || p.ReleaseWorkID == work.WorkID && p.PlanHash == work.PlanHash && p.ArtifactDigest == work.ArtifactDigest
}

func (s *Store) readRoutedWorkState(ctx context.Context, keys commitKeys, authScope controller.AtomicCommit,
	conditions []clientv3.Cmp, ops []clientv3.Op,
) ([]*mvccpb.KeyValue, error) {
	reply, err := s.txn(ctx).If(conditions...).Then(ops...).
		Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		state, err := transactionReads(reply.Responses, 2)
		if err == nil && !validFence(state[0], state[1], authScope) {
			return nil, controller.ErrAuthorizationChanged
		}
		return nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, len(ops))
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	return rows, nil
}

func routedOverallPhase(status *domain.RoutedWorkStatus, revision uint64) domain.RoutedInstallPhase {
	if revision < status.DesiredRevision {
		return domain.RoutedInstallSuperseded
	}
	confirmed, unknown := 0, false
	for _, node := range status.Nodes {
		switch node.Phase {
		case domain.RoutedInstallUnknown:
			unknown = true
		case domain.RoutedInstallConflicted:
			return domain.RoutedInstallConflicted
		case domain.RoutedInstallConfirmed:
			confirmed++
		}
	}
	switch {
	case unknown:
		return domain.RoutedInstallUnknown
	case confirmed == len(status.Nodes):
		return domain.RoutedInstallConfirmed
	case confirmed != 0:
		return domain.RoutedInstallPartial
	default:
		return domain.RoutedInstallAwaiting
	}
}
