package nativeimport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type Authorizer interface {
	AuthorizeInventoryObservationRead(context.Context, string, string, string) (controller.CommitAuthorization, error)
	AuthorizeIntentRead(context.Context, string, string, string) (controller.CommitAuthorization, error)
	AuthorizeCommit(context.Context, string, string, string) (controller.CommitAuthorization, error)
}

type DraftReader interface {
	controller.CurrentIntentStore
	LookupPolicyPackage(context.Context, controller.AtomicIntentRead) (domain.PolicyPackageRecord, bool, error)
}

// MappingResolver selects only trusted current observations, confirmed
// interfaces and capability-backed egresses. Browser data supplies IDs.
type MappingResolver interface {
	ResolveNativeImportMappings(context.Context, string, domain.NodeRecoveryScope, string, []domain.RoleBindingSubject, []string) ([]compiler.NativeImportSubject, []compiler.NativeImportEgress, error)
	NativeImportEgressOptions(context.Context, string, domain.NodeRecoveryScope) ([]compiler.NativeImportEgress, error)
}

type Browser struct {
	v1.UnimplementedNativePolicyImportServiceServer
	broker    *Broker
	auth      inventory.Authenticator
	authorize Authorizer
	drafts    DraftReader
	mappings  MappingResolver
}

func NewBrowser(broker *Broker, auth inventory.Authenticator, authorize Authorizer, drafts DraftReader, mappings MappingResolver) (*Browser, error) {
	if broker == nil || auth == nil || authorize == nil || drafts == nil || mappings == nil {
		return nil, controller.ErrServiceNotConfigured
	}
	return &Browser{broker: broker, auth: auth, authorize: authorize, drafts: drafts, mappings: mappings}, nil
}

func (s *Browser) ListNativeImportSources(ctx context.Context, req *v1.ListNativeImportSourcesRequest) (*v1.ListNativeImportSourcesResponse, error) {
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, browserError(errInvalid)
	}
	scope := domain.NodeRecoveryScope{TenantID: req.TenantId, NodeID: req.NodeId, NamespaceID: req.NamespaceId}
	if !validNodeScope(scope) {
		return nil, browserError(errInvalid)
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	fence, err := s.nodeFence(ctx, actor, scope)
	if err != nil {
		return nil, browserError(err)
	}
	formats, connected, err := s.broker.sourcesFor(ctx, scope, fence)
	if err != nil {
		return nil, browserError(err)
	}
	out := &v1.ListNativeImportSourcesResponse{Connected: connected}
	for _, format := range formats {
		out.Sources = append(out.Sources, &v1.NativePolicyImportSource{SourceId: format, Format: format})
	}
	return out, nil
}

func (s *Browser) StartNativePolicyImport(ctx context.Context, req *v1.StartNativePolicyImportRequest) (*v1.NativePolicyImportView, error) {
	job, subjects, err := nativeJobRequest(req)
	if err != nil {
		return nil, browserError(err)
	}
	job.actor, err = s.actor(ctx)
	if err != nil {
		return nil, err
	}
	intent, err := s.authorizeJob(ctx, job)
	if err != nil {
		return nil, browserError(err)
	}
	job.fence = intent.AuthorizationFence
	if job.resource == "" {
		enqueued, err := s.broker.enqueueFor(ctx, job)
		if err != nil {
			return nil, browserError(err)
		}
		return jobView(enqueued), nil
	}
	if req.SourceCatalogJobId != nil {
		if err := s.checkSourceSelections(ctx, job, *req.SourceCatalogJobId); err != nil {
			return nil, browserError(err)
		}
	}
	if job.expectedRevision != nil {
		draft, err := s.readDraft(ctx, intent)
		if err != nil {
			return nil, browserError(err)
		}
		if draft.Revision != *req.BaseRevision || draft.DraftDigest != req.GetBaseSha256() {
			return nil, browserError(errStale)
		}
		job.base = bytes.Clone(draft.Draft)
	}

	input := req.GetEgressInputResourceId()
	if input == "" && !job.task.SourceOnly {
		input = job.resource
	}
	if input != "" && !domain.ValidPolicyPackageScope(job.scope.TenantID, input) {
		return nil, browserError(errInvalid)
	}
	job.task.Catalog.Subjects, job.task.Catalog.Egresses, err = s.mappings.ResolveNativeImportMappings(ctx, job.actor, job.scope, input, subjects, req.EgressIds)
	if err != nil {
		return nil, browserError(err)
	}
	if after, err := s.authorizeJob(ctx, job); err != nil || after.AuthorizationFence != intent.AuthorizationFence {
		if err == nil {
			err = controller.ErrAuthorizationChanged
		}
		return nil, browserError(err)
	}
	enqueued, err := s.broker.enqueueFor(ctx, job)
	if err != nil {
		return nil, browserError(err)
	}
	return jobView(enqueued), nil
}

func (s *Browser) ListNativeImportEgresses(ctx context.Context, req *v1.ListNativeImportSourcesRequest) (*v1.ListNativeImportEgressesResponse, error) {
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, browserError(errInvalid)
	}
	scope := domain.NodeRecoveryScope{TenantID: req.TenantId, NodeID: req.NodeId, NamespaceID: req.NamespaceId}
	if !validNodeScope(scope) {
		return nil, browserError(errInvalid)
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	fence, err := s.nodeFence(ctx, actor, scope)
	if err != nil {
		return nil, browserError(err)
	}
	choices, err := s.mappings.NativeImportEgressOptions(ctx, actor, scope)
	if err != nil {
		return nil, browserError(err)
	}
	if current, err := s.nodeFence(ctx, actor, scope); err != nil || current != fence {
		if err == nil {
			err = controller.ErrAuthorizationChanged
		}
		return nil, browserError(err)
	}
	out := &v1.ListNativeImportEgressesResponse{}
	for _, choice := range choices {
		name := choice.GatewayName
		if name == "" {
			name = choice.InterfaceKey
		}
		option := &v1.NativeImportEgressOption{Id: choice.ID, DisplayName: name, NativeInterface: choice.Device}
		if choice.NextHop.IsValid() {
			option.NextHop = choice.NextHop.String()
		}
		for _, value := range []string{name, choice.Device, choice.InterfaceKey, option.NextHop} {
			fingerprint := compiler.NativeImportOutletFingerprint(value)
			if fingerprint != "" && !slices.Contains(option.OutletFingerprints, fingerprint) {
				option.OutletFingerprints = append(option.OutletFingerprints, fingerprint)
			}
		}
		out.Egresses = append(out.Egresses, option)
	}
	return out, nil
}

func (s *Browser) checkSourceSelections(ctx context.Context, job browserJob, id string) error {
	source, err := s.broker.lookupFor(ctx, job.scope.TenantID, job.actor, id)
	if err != nil || time.Since(source.started) >= jobLifetime || source.scope != job.scope || source.resource != "" || source.fence != job.fence ||
		!source.task.SourceOnly || source.task.Catalog.Format != job.task.Catalog.Format || source.result == nil || source.result.Catalog == nil ||
		source.result.Catalog.Fingerprint != job.task.Fingerprint {
		return errStale
	}
	rows := source.result.Catalog.Rows
	selected := map[string]bool{}
	for _, id := range job.task.Selections {
		if selected[id] || !slices.ContainsFunc(rows, func(row compiler.NativeImportCatalogRow) bool { return row.Copyable && row.SelectionID == id }) {
			return errInvalid
		}
		selected[id] = true
	}
	return nil
}

func nativeJobRequest(req *v1.StartNativePolicyImportRequest) (browserJob, []domain.RoleBindingSubject, error) {
	var empty browserJob
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || !compiler.NativeImportSourceID(req.SourceId) ||
		len(req.SubjectRefs) > 1024 || len(req.EgressIds) > 128 || len(req.ReplaceRuleIds) > 128 {
		return empty, nil, errInvalid
	}
	scope := domain.NodeRecoveryScope{TenantID: req.TenantId, NodeID: req.NodeId, NamespaceID: req.NamespaceId}
	if !validNodeScope(scope) {
		return empty, nil, errInvalid
	}
	job := browserJob{scope: scope, resource: req.PolicyResourceId, task: compiler.NativeImportTask{
		Catalog: compiler.NativeImportCatalogRequest{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Format: req.SourceId},
	}}
	if req.SourceOnly {
		if job.resource != "" || len(req.SubjectRefs) != 0 || len(req.EgressIds) != 0 || req.CatalogSha256 != nil || len(req.SelectionIds) != 0 ||
			req.BaseRevision != nil || req.BaseSha256 != nil || len(req.ReplaceRuleIds) != 0 || req.EgressInputResourceId != nil || req.SourceCatalogJobId != nil {
			return empty, nil, errInvalid
		}
		job.task.SourceOnly = true
		return job, nil, nil
	}
	if !domain.ValidPolicyPackageScope(req.TenantId, job.resource) || len(req.SubjectRefs) == 0 || len(req.EgressIds) == 0 {
		return empty, nil, errInvalid
	}
	if req.SourceCatalogJobId != nil {
		if req.CatalogSha256 == nil || !validDigest(*req.SourceCatalogJobId) {
			return empty, nil, errInvalid
		}
		job.task.SourceOnly = true
	}
	subjects := make([]domain.RoleBindingSubject, 0, len(req.SubjectRefs))
	seen := map[domain.RoleBindingSubject]bool{}
	for _, ref := range req.SubjectRefs {
		if ref == nil || len(ref.ProtoReflect().GetUnknown()) != 0 {
			return empty, nil, errInvalid
		}
		subject := domain.RoleBindingSubject{TenantID: ref.TenantId, NodeID: ref.NodeId, IngressPointID: ref.IngressPointId, SubjectID: ref.SubjectId}
		if !subject.Valid() || subject.TenantID != scope.TenantID || subject.NodeID != scope.NodeID || seen[subject] {
			return empty, nil, errInvalid
		}
		seen[subject] = true
		subjects = append(subjects, subject)
	}
	if req.CatalogSha256 == nil {
		if len(req.SelectionIds) != 0 || req.BaseRevision != nil || req.BaseSha256 != nil || len(req.ReplaceRuleIds) != 0 {
			return empty, nil, errInvalid
		}
	} else {
		if !validDigest(req.GetCatalogSha256()) || !validDigest(req.GetBaseSha256()) || req.BaseRevision == nil ||
			len(req.SelectionIds) == 0 || len(req.SelectionIds) > 128 {
			return empty, nil, errInvalid
		}
		revision := *req.BaseRevision
		job.expectedRevision = &revision
		job.task.Fingerprint = *req.CatalogSha256
		job.task.Selections = slices.Clone(req.SelectionIds)
		job.replaceRuleIDs = slices.Clone(req.ReplaceRuleIds)
	}
	return job, subjects, nil
}

func (s *Browser) GetNativePolicyImport(ctx context.Context, req *v1.GetNativePolicyImportRequest) (*v1.NativePolicyImportView, error) {
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || !validDigest(req.JobId) {
		return nil, browserError(errInvalid)
	}
	actor, err := s.actor(ctx)
	if err != nil {
		return nil, err
	}
	job, err := s.broker.lookupFor(ctx, req.TenantId, actor, req.JobId)
	if err != nil {
		return nil, browserError(err)
	}
	if intent, err := s.authorizeJob(ctx, job); err != nil {
		return nil, browserError(err)
	} else if intent.AuthorizationFence != job.fence {
		return nil, browserError(errStale)
	}
	out := jobView(job)
	if out.State == "ready" && job.result.Transfer != nil {
		proposal, err := compiler.MergeNativePolicyImportTransfer(job.task, job.result.Transfer, job.replaceRuleIDs, job.base)
		if err != nil || len(proposal.Candidate) > domain.MaxPolicyPackageDraftBytes {
			out.State = "unsupported"
			return out, nil
		}
		out.CandidateJson, out.CandidateSha256, out.BaseRevision = proposal.Candidate, proposal.CandidateHash, job.expectedRevision
	}
	return out, nil
}

func (s *Browser) actor(ctx context.Context) (string, error) {
	p, err := s.auth.Authenticate(ctx)
	if errors.Is(err, inventory.ErrUnauthenticated) || err == nil && p.ID == "" {
		return "", kerrors.Unauthorized("UNAUTHENTICATED", "请重新登录后查看原有配置")
	}
	if err != nil {
		return "", kerrors.ServiceUnavailable("AUTHENTICATION_UNAVAILABLE", "暂时无法确认登录状态，请稍后重试")
	}
	return p.ID, nil
}

func (s *Browser) nodeFence(ctx context.Context, actor string, scope domain.NodeRecoveryScope) (domain.AuthFencePreconditions, error) {
	grant, err := s.authorize.AuthorizeInventoryObservationRead(ctx, actor, scope.TenantID, scope.NodeID)
	if err != nil {
		return domain.AuthFencePreconditions{}, err
	}
	return controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
		TenantID: scope.TenantID, ResourceID: scope.NodeID, ActorID: actor, Operation: domain.AuthOperationInventoryObservationRead,
	}, grant.Decision)
}

func (s *Browser) authorizeJob(ctx context.Context, job browserJob) (controller.AtomicIntentRead, error) {
	var empty controller.AtomicIntentRead
	node, err := s.nodeFence(ctx, job.actor, job.scope)
	if err != nil {
		return empty, err
	}
	if job.resource == "" && job.task.SourceOnly {
		return controller.AtomicIntentRead{TenantID: job.scope.TenantID, AuthorizationFence: node}, nil
	}
	use := domain.AuthUseRequest{TenantID: job.scope.TenantID, ActorID: job.actor, ResourceID: job.resource, Operation: domain.AuthOperationIntentRead}
	readGrant, err := s.authorize.AuthorizeIntentRead(ctx, job.actor, job.scope.TenantID, job.resource)
	if err != nil {
		return empty, err
	}
	read, err := controller.AuthorizeFenceUse(readGrant.Fence, readGrant.Epoch, use, readGrant.Decision)
	if err != nil {
		return empty, err
	}
	if job.expectedRevision != nil {
		writeGrant, err := s.authorize.AuthorizeCommit(ctx, job.actor, job.scope.TenantID, job.resource)
		if err != nil {
			return empty, err
		}
		use.Operation = controller.CommitIntentOperation
		write, err := controller.AuthorizeFenceUse(writeGrant.Fence, writeGrant.Epoch, use, writeGrant.Decision)
		if err != nil {
			return empty, err
		}
		if write != read {
			return empty, controller.ErrAuthorizationChanged
		}
	}
	if node != read {
		return empty, controller.ErrAuthorizationChanged
	}
	return controller.AtomicIntentRead{TenantID: job.scope.TenantID, ResourceID: job.resource, AuthorizationFence: read}, nil
}

func (s *Browser) readDraft(ctx context.Context, query controller.AtomicIntentRead) (domain.PolicyPackageRecord, error) {
	var empty domain.PolicyPackageRecord
	draft, found, err := s.drafts.LookupPolicyPackage(ctx, query)
	if err != nil {
		return empty, err
	}
	if !found || draft.Archived {
		return empty, errUnavailable
	}
	if draft.Revision == 0 {
		current, found, err := s.drafts.LookupCurrentIntent(ctx, query)
		if err != nil {
			return empty, err
		}
		if !found {
			return empty, errUnavailable
		}
		draft.Draft, draft.DraftDigest = current.Content, current.Digest
	}
	return draft, nil
}

func jobView(job browserJob) *v1.NativePolicyImportView {
	out := &v1.NativePolicyImportView{JobId: job.task.ID, State: "queued", Format: job.task.Catalog.Format}
	if time.Since(job.started) >= jobLifetime {
		out.State = "expired"
		return out
	}
	if job.result == nil {
		return out
	}
	out.State = job.result.State
	if catalog := job.result.Catalog; catalog != nil {
		out.CatalogSha256, out.UnavailableCount = catalog.Fingerprint, uint32(catalog.UnavailableCount)
		for _, item := range catalog.Rows {
			row := &v1.NativeImportSelectionRow{SelectionId: item.SelectionID, Position: uint32(item.Position), SummaryKind: item.SummaryKind,
				Copyable: item.Copyable || !job.task.SourceOnly}
			for _, value := range item.Rules {
				rule := &v1.NativeImportRuleSummary{EgressId: value.EgressID, OutletFingerprint: value.OutletFingerprint}
				for _, source := range value.Sources {
					rule.Sources = append(rule.Sources, source.String())
				}
				for _, destination := range value.Destinations {
					rule.Destinations = append(rule.Destinations, destination.String())
				}
				for _, number := range value.Protocols {
					rule.Protocols = append(rule.Protocols, uint32(number))
				}
				for _, port := range value.DestinationPorts {
					rule.DestinationPorts = append(rule.DestinationPorts, &v1.NativeImportPortRange{First: uint32(port.First), Last: uint32(port.Last)})
				}
				row.Rules = append(row.Rules, rule)
			}
			out.Rows = append(out.Rows, row)
		}
	}
	return out
}

func validNodeScope(scope domain.NodeRecoveryScope) bool {
	return (domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "native-import"}).Valid()
}

func validDigest(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == value
}

func shaDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func browserError(err error) error {
	switch {
	case errors.Is(err, errInvalid), errors.Is(err, controller.ErrInvalidRequest):
		return kerrors.BadRequest("NATIVE_IMPORT_INVALID", "所选规则或映射无效，请重新选择")
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("FORBIDDEN", "当前账户无权查看此节点配置或修改目标策略包")
	case errors.Is(err, errNotFound):
		return kerrors.NotFound("NATIVE_IMPORT_NOT_FOUND", "找不到导入记录，请重新读取原有规则")
	case errors.Is(err, errStale), errors.Is(err, controller.ErrAuthorizationChanged):
		return kerrors.Conflict("NATIVE_IMPORT_CHANGED", "原有规则、权限或草稿已变更，请重新读取后再复制")
	case errors.Is(err, errMappingUnavailable), errors.Is(err, controller.ErrIntentNotFound):
		return kerrors.New(422, "NATIVE_IMPORT_MAPPING_UNAVAILABLE", "找不到所选规则对应的已确认设备和可用出口，请调整映射")
	default:
		return kerrors.ServiceUnavailable("NATIVE_IMPORT_UNAVAILABLE", "暂时读不到节点上的原有规则，请确认节点在线后刷新")
	}
}
