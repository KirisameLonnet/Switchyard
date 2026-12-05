package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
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
	Assignment           domain.RouteStageAssignment `json:"assignment"`
	Projection           []byte                      `json:"projection"`
	PredecessorOperation string                      `json:"predecessorOperationId,omitempty"`
	PredecessorRevision  int64                       `json:"predecessorModRevision,omitempty"`
	Takeover             *domain.SignedRouteTakeover `json:"takeover,omitempty"`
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

func routeStageGenerationKey(root string, scope domain.NodeRecoveryScope, fence uint64) string {
	base := routeStageScopeKey(root, scope)
	if fence == 1 {
		return base
	}
	return base + "/assignments/" + strconv.FormatUint(fence, 10)
}

func routeStageReadyKey(root string, target domain.RouteStageIdentity, fence uint64) string {
	return routeStageGenerationKey(root, target.Scope, fence) + "/ready/" + component(target.StepID)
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
	return readStagedRouteAssignmentForHead(row, head, scope, headDigest(head))
}

func (s *Store) readStagedRouteAssignment(row *mvccpb.KeyValue, scope domain.NodeRecoveryScope) (stagedRouteAssignment, error) {
	return readStagedRouteAssignmentForHead(row, s.writer.head, scope, s.writer.digest)
}

func readStagedRouteAssignmentForHead(row *mvccpb.KeyValue, head WriterHead, scope domain.NodeRecoveryScope, digest string) (stagedRouteAssignment, error) {
	var record stagedRouteAssignment
	if !durableAuthRecord(row, routeStageRecordLimit) || decode(row.Value, &record) != nil ||
		!activeRouteStageAssignment(head, record.Assignment) || record.Assignment.Scope != scope ||
		len(record.Projection) == 0 || digestBytes(record.Projection) != record.Assignment.ProjectedArtifactDigest {
		return stagedRouteAssignment{}, ErrRouteStageAssignment
	}
	if (record.Assignment.PredecessorDigest == "") != (record.PredecessorOperation == "") ||
		(record.PredecessorOperation == "") != (record.PredecessorRevision == 0) ||
		record.PredecessorOperation != "" && (!sandboxNodeID(record.PredecessorOperation) || record.PredecessorRevision <= 0) {
		return stagedRouteAssignment{}, ErrRouteStageAssignment
	}
	if !stageTakeoverMatchesHead(record.Assignment, record.Takeover, head, digest) {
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
	publication.conditions = append(publication.conditions, pfScopeNotRetired(s.root, scope))
	if artifact.OpenWrt != nil {
		guards, err := s.pinPFRetirementPeerInstall(ctx, scope, release, artifact.OpenWrt)
		if err != nil {
			return empty, err
		}
		publication.conditions = append(publication.conditions, guards...)
	}
	var sharedPF *domain.OPNsenseMeshLocalBaseline
	if artifact.OPNsense != nil && artifact.OPNsense.Native.Policy != nil {
		sharedPF = artifact.OPNsense.Native.Policy.MeshLocal
		if staged := artifact.OPNsense.Native.Policy.StagedLocal; staged != nil {
			guards, err := s.pinStagedLocalPublication(ctx, scope, staged)
			if err != nil {
				return empty, err
			}
			publication.conditions = append(publication.conditions, guards...)
		}
	}
	for range routeStageCompareAttempts {
		currentKey := routeStageAssignmentKey(s.root, scope)
		view, err := s.txn(ctx).If(publication.conditions...).Then(clientv3.OpGet(currentKey)).Commit()
		if err != nil || !view.Succeeded {
			return empty, ErrRouteStageAssignment
		}
		currentRows, err := transactionReads(view.Responses, 1)
		if err != nil {
			return empty, ErrRouteStageAssignment
		}
		current := currentRows[0]
		next := wanted
		var predecessorOperation string
		var predecessorRevision int64
		names := routeStageAssignmentRecords(s.root, wanted)
		var previous stagedRouteAssignment
		var takeover *domain.SignedRouteTakeover
		if current != nil {
			previous, err = s.readStagedRouteAssignment(current, scope)
			if err != nil {
				previous, takeover, err = s.readTransferredRouteAssignment(ctx, current, scope)
			} else {
				takeover = previous.Takeover
			}
			if err != nil {
				return empty, fmt.Errorf("read prior staged assignment: %w", err)
			}
			if previous.Assignment.Platform != platform || previous.Assignment.Release.ResourceID != release.ResourceID {
				return empty, ErrRouteStageAssignment
			}
			names = routeStageAssignmentRecords(s.root, previous.Assignment)
		}
		watermarkKey := routeStageConfirmedKey(s.root, scope)
		names = append(names, watermarkKey)
		if artifact.OpenWrt != nil {
			_, watermark := openWrtRoutedReceiptKeys(s.root, scope, "")
			names = append(names, blockPermitKey(s.root, scope.TenantID, scope.NodeID, scope.NamespaceID), watermark)
			if neutral := artifact.OpenWrt.MeshLocalNeutral; neutral != nil {
				permit := neutral.Installation.Permit
				history, _ := openWrtRoutedReceiptKeys(s.root, scope, permit.OperationID)
				names = append(names, blockAssignmentKey(s.root, permit), history)
			}
		}
		checks := append([]clientv3.Cmp(nil), publication.conditions...)
		checks = append(checks, recordCondition(currentKey, current))
		view, err = s.txn(ctx).If(checks...).Then(routedDependencyReads(names)...).Commit()
		if err != nil {
			return empty, err
		}
		if !view.Succeeded {
			continue
		}
		rows, err := transactionReads(view.Responses, len(names))
		if err != nil || rows[2] != nil || rows[3] != nil {
			return empty, ErrRouteStageAssignment
		}
		if sharedPF == nil {
			if rows[4] != nil || rows[5] != nil {
				return empty, ErrRouteStageAssignment
			}
		} else {
			proof, valid := decodeOPNsenseReceipt(rows[5], s.writer.head, scope)
			legacy, validPermit := decodeOPNsenseRecord(rows[4], scope)
			if platform != string(compiler.RoutePlatformOPNsense) || !valid || !validPermit ||
				!reflect.DeepEqual(proof, sharedPF.Installation) || !reflect.DeepEqual(legacy.Permit, proof.Installation.Permit) ||
				legacy.Artifact.Plan.Policy == nil || !reflect.DeepEqual(legacy.Artifact.Plan.Policy.Program, sharedPF.Program) {
				return empty, ErrRouteStageAssignment
			}
			history, err := s.opnsenseReceiptHistory(ctx, proof.Installation.Permit, rows[5], names[5])
			if err != nil {
				return empty, ErrRouteStageAssignment
			}
			checks = append(checks, history)
		}
		if artifact.OpenWrt != nil {
			if neutral := artifact.OpenWrt.MeshLocalNeutral; neutral == nil {
				if rows[7] != nil || rows[8] != nil {
					return empty, ErrRouteStageAssignment
				}
			} else {
				var proof domain.SignedOpenWrtRoutedInstallation
				var legacy domain.InitialBlockPermit
				if rows[7] != nil || !durableAuthRecord(rows[8], maxRoutedReceipt) || decode(rows[8].Value, &proof) != nil ||
					!validOpenWrtRoutedReceipt(proof, s.writer.head, scope) || proof != *neutral ||
					!durableAuthRecord(rows[9], 8<<10) || !immutableKV(rows[9]) || decode(rows[9].Value, &legacy) != nil ||
					legacy != neutral.Installation.Permit || !immutableKV(rows[10]) || !sameDurableAssignment(rows[8], rows[10]) {
					return empty, ErrRouteStageAssignment
				}
			}
		}
		for i, key := range names {
			checks = append(checks, recordCondition(key, rows[i]))
		}
		if current == nil {
			if rows[1] != nil || rows[6] != nil {
				return empty, ErrRouteStageAssignment
			}
		} else {
			if !stagedAssignmentMatchesHistory(rows[0], rows[1]) {
				return empty, ErrRouteStageAssignment
			}
			if activeRouteStageAssignment(head, previous.Assignment) && previous.Assignment.Release == release && previous.Assignment.ProjectedArtifactDigest == wanted.ProjectedArtifactDigest {
				return previous.Assignment, nil
			}
			if previous.Assignment.Fence == math.MaxUint64 || release.Revision <= previous.Assignment.Release.Revision {
				return empty, ErrRouteStageAssignment
			}
			next.Fence = previous.Assignment.Fence + 1
			predecessorChecks, predecessor, err := s.pinStageAssignmentPredecessor(ctx, &next, previous.Assignment, rows[6], takeover)
			if err != nil {
				return empty, fmt.Errorf("pin prior staged activation: %w", err)
			}
			predecessorOperation = predecessor.Receipt.Permit.OperationID
			predecessorRevision = rows[6].ModRevision
			checks = append(checks, predecessorChecks...)
			history := routeStageAssignmentHistory(s.root, next)
			checks = append(checks, recordCondition(history, nil))
		}
		if next.TakeoverDigest == "" {
			takeover = nil
		}
		encoded, err := json.Marshal(stagedRouteAssignment{Assignment: next, Projection: projected, PredecessorOperation: predecessorOperation, PredecessorRevision: predecessorRevision, Takeover: takeover})
		if err != nil || len(encoded) > routeStageRecordLimit {
			return empty, ErrRouteStageAssignment
		}
		result, err := s.txn(ctx).If(checks...).Then(clientv3.OpPut(currentKey, string(encoded)),
			clientv3.OpPut(routeStageAssignmentHistory(s.root, next), string(encoded))).Commit()
		if err != nil {
			return empty, err
		}
		if result.Succeeded {
			return next, nil
		}
	}
	return empty, ErrRouteStageAssignment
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
