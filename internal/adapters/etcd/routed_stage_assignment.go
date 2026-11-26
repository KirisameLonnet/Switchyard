package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrRouteStageAssignment = errors.New("staged route assignment is unavailable or no longer authorized")

const routeStageRecordLimit = 256 << 10

type stagedRouteAssignment struct {
	Assignment domain.RouteStageAssignment `json:"assignment"`
	Projection []byte                      `json:"projection"`
}

func routeStageScopeKey(root string, scope domain.NodeRecoveryScope) string {
	return root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) +
		"/namespaces/" + component(scope.NamespaceID) + "/route-stages"
}

func routeStageAssignmentKey(root string, scope domain.NodeRecoveryScope) string {
	return routeStageScopeKey(root, scope) + "/assignment"
}

func routeStageAssignmentHistory(root string, assignment domain.RouteStageAssignment) string {
	return routeStageScopeKey(root, assignment.Scope) + "/assignment-history/" +
		component(assignment.Epoch) + "/" + strconv.FormatUint(assignment.Fence, 10)
}

func routeStageReadyKey(root string, target domain.RouteStageIdentity) string {
	return routeStageScopeKey(root, target.Scope) + "/ready/" + component(target.StepID)
}

func stagedReleaseKeys(root, tenant string, release domain.RouteStageRelease) commitKeys {
	return keysFor(root, controller.AtomicCommit{TenantID: tenant, ResourceID: release.ResourceID}, release.Revision, release.WorkID)
}

func stageProjectionScope(scope domain.NodeRecoveryScope, platform string) compiler.StagedRouteScope {
	return compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID},
		Platform: compiler.RoutePlatform(platform)}
}

func activeRouteStageAssignment(head WriterHead, assignment domain.RouteStageAssignment) bool {
	_, signer := head.routedSigner(assignment.Scope)
	return assignment.Valid() && head.State == "active" && signer && head.AuthorityID == assignment.AuthorityID &&
		head.Epoch == assignment.Epoch && head.Generation == assignment.AuthorityGeneration
}

func readStagedRouteAssignment(row *mvccpb.KeyValue, head WriterHead, scope domain.NodeRecoveryScope) (stagedRouteAssignment, error) {
	var record stagedRouteAssignment
	if !durableAuthRecord(row, routeStageRecordLimit) || decode(row.Value, &record) != nil ||
		!activeRouteStageAssignment(head, record.Assignment) || record.Assignment.Scope != scope ||
		len(record.Projection) == 0 || digestBytes(record.Projection) != record.Assignment.ProjectedArtifactDigest {
		return stagedRouteAssignment{}, ErrRouteStageAssignment
	}
	return record, nil
}

// AssignRouteStages shares one namespace fence across the four native steps.
// A retry returns the same fence while the exact Work and input generation
// remain current. No stage is authorized by creating an assignment.
func (s *Store) AssignRouteStages(ctx context.Context, scope domain.NodeRecoveryScope, platform string,
	release domain.RouteStageRelease,
) (domain.RouteStageAssignment, error) {
	var empty domain.RouteStageAssignment
	if s == nil || s.writer == nil || ctx == nil {
		return empty, ErrRouteStageAssignment
	}
	head := s.writer.head
	wanted := domain.RouteStageAssignment{Scope: scope, Platform: platform, AuthorityID: head.AuthorityID,
		Epoch: head.Epoch, AuthorityGeneration: head.Generation, Fence: 1, Release: release, ProjectedArtifactDigest: release.ArtifactDigest}
	if !activeRouteStageAssignment(head, wanted) {
		return empty, ErrRouteStageAssignment
	}
	publication, err := s.pinRoutedRelease(ctx, stagedReleaseKeys(s.root, scope.TenantID, release), release.Revision, release.InputGeneration,
		scope.TenantID, release.ResourceID, release.WorkID, release.PlanHash, release.ArtifactDigest)
	if err != nil {
		return empty, err
	}
	stagedScope := stageProjectionScope(scope, platform)
	projected, err := compiler.ProjectStagedRouteNodeArtifact(publication.raw, scope.TenantID, stagedScope, release.PlanHash)
	if err != nil {
		return empty, ErrRouteStageAssignment
	}
	artifact, _, err := compiler.VerifyStagedRouteNodeArtifact(projected, scope.TenantID, stagedScope, domain.PrepareEgress, release.PlanHash)
	if err != nil || !routedInputManifestMatches(artifact.Inputs, publication.inputs) {
		return empty, ErrRouteStageAssignment
	}
	wanted.ProjectedArtifactDigest = digestBytes(projected)
	names := routeStageAssignmentRecords(s.root, wanted)
	view, err := s.txn(ctx).If(publication.conditions...).Then(routedDependencyReads(names)...).Commit()
	if err != nil || !view.Succeeded {
		return empty, ErrRouteStageAssignment
	}
	rows, err := transactionReads(view.Responses, len(names))
	if err != nil || slices.ContainsFunc(rows[2:], func(row *mvccpb.KeyValue) bool { return row != nil }) {
		return empty, ErrRouteStageAssignment
	}
	if rows[0] != nil {
		previous, err := readStagedRouteAssignment(rows[0], head, scope)
		if err != nil || !stagedAssignmentMatchesHistory(rows[0], rows[1]) ||
			previous.Assignment.Platform != platform || previous.Assignment.Release.ResourceID != release.ResourceID {
			return empty, ErrRouteStageAssignment
		}
		if previous.Assignment.Release == release && previous.Assignment.ProjectedArtifactDigest == wanted.ProjectedArtifactDigest {
			return previous.Assignment, nil
		}
		// Transitioning an installed program also requires a trusted local
		// prior checkpoint. Keep its assignment until that can be verified.
		return empty, ErrRouteStageAssignment
	}
	if rows[1] != nil {
		return empty, ErrRouteStageAssignment
	}
	encoded, err := json.Marshal(stagedRouteAssignment{Assignment: wanted, Projection: projected})
	if err != nil || len(encoded) > routeStageRecordLimit {
		return empty, ErrRouteStageAssignment
	}
	conditions := append([]clientv3.Cmp(nil), publication.conditions...)
	for i, key := range names {
		conditions = append(conditions, recordCondition(key, rows[i]))
	}
	result, err := s.txn(ctx).If(conditions...).Then(
		clientv3.OpPut(names[0], string(encoded)), clientv3.OpPut(names[1], string(encoded))).Commit()
	if err != nil {
		return empty, ErrRouteStageAssignment
	}
	if !result.Succeeded {
		replayed, err := s.txn(ctx).If(publication.conditions...).Then(routedDependencyReads(names)...).Commit()
		if err != nil || !replayed.Succeeded {
			return empty, ErrRouteStageAssignment
		}
		rows, err := transactionReads(replayed.Responses, len(names))
		if err != nil || !stagedAssignmentMatchesHistory(rows[0], rows[1]) || !bytes.Equal(rows[0].Value, encoded) ||
			slices.ContainsFunc(rows[2:], func(row *mvccpb.KeyValue) bool { return row != nil }) {
			return empty, ErrRouteStageAssignment
		}
	}
	return wanted, nil
}

func stagedAssignmentMatchesHistory(current, history *mvccpb.KeyValue) bool {
	return durableAuthRecord(current, routeStageRecordLimit) && durableAuthRecord(history, routeStageRecordLimit) &&
		immutableKV(history) && history.ModRevision == current.ModRevision && bytes.Equal(history.Value, current.Value)
}

func routeStageAssignmentRecords(root string, assignment domain.RouteStageAssignment) []string {
	scope := assignment.Scope
	linux, _ := routedKeys(root, scope.TenantID, scope.NodeID, scope.NamespaceID, "")
	_, linuxWatermark := routedReceiptKeys(root, domain.RoutedPlanPermit{
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
	})
	pf, _ := opnsenseAssignmentKeys(root, scope, "")
	_, pfWatermark := opnsenseReceiptKeys(root, scope, "")
	return []string{routeStageAssignmentKey(root, scope), routeStageAssignmentHistory(root, assignment), linux, linuxWatermark, pf, pfWatermark}
}
