package nativeimport

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const (
	SourceLifetime = sourceLifetime
	JobLifetime    = jobLifetime
	ClaimLifetime  = claimLifetime
	MaxJobs        = maxJobs
	MaxNodes       = maxNodes
)

var (
	ErrBrokerInvalid     = errInvalid
	ErrBrokerUnavailable = errUnavailable
	ErrBrokerNotFound    = errNotFound
	ErrBrokerStale       = errStale
)

// BrokerJob is a bounded, temporary read-only job. The draft is used by the
// browser side only. The node receives Task, never the draft or session data.
type BrokerJob struct {
	Scope            domain.NodeRecoveryScope      `json:"scope"`
	Actor            string                        `json:"actor"`
	Resource         string                        `json:"resource,omitempty"`
	Fence            domain.AuthFencePreconditions `json:"fence"`
	Task             compiler.NativeImportTask     `json:"task"`
	Started          time.Time                     `json:"started"`
	ExpectedRevision *uint64                       `json:"expectedRevision,omitempty"`
	Base             []byte                        `json:"base,omitempty"`
	ReplaceRuleIDs   []string                      `json:"replaceRuleIds,omitempty"`
	Result           *compiler.NativeImportResult  `json:"result,omitempty"`
	ResultDigest     string                        `json:"resultDigest,omitempty"`
	ReportedBy       string                        `json:"reportedBy,omitempty"`
}

func (job BrokerJob) Valid() bool {
	if !validNodeScope(job.Scope) || job.Actor == "" || len(job.Actor) > 1024 || job.Started.IsZero() || !job.Task.Valid() ||
		job.Task.Catalog.TenantID != job.Scope.TenantID || job.Task.Catalog.NodeID != job.Scope.NodeID || job.Task.Catalog.NamespaceID != job.Scope.NamespaceID ||
		job.Fence.TenantID != job.Scope.TenantID || job.Fence.FenceRevision == 0 || job.Fence.EpochRevision == 0 || len(job.Base) > domain.MaxPolicyPackageDraftBytes ||
		len(job.ReplaceRuleIDs) > 128 || job.Resource == "" && !job.Task.SourceOnly || job.Resource != "" && !domain.ValidPolicyPackageScope(job.Scope.TenantID, job.Resource) {
		return false
	}
	if job.Result == nil {
		return job.ResultDigest == "" && job.ReportedBy == ""
	}
	raw, err := json.Marshal(job.Result)
	return err == nil && len(raw) <= compiler.MaxNativeImportTransferBytes && shaDigest(raw) == job.ResultDigest && job.ReportedBy != "" &&
		compiler.ValidateNativeImportResult(job.Task, *job.Result)
}

type BrokerStore interface {
	NativeImportSources(context.Context, domain.NodeRecoveryScope, domain.AuthFencePreconditions) ([]string, bool, error)
	EnqueueNativeImport(context.Context, BrokerJob) error
	ReadNativeImportJob(ctx context.Context, tenant, actor, id string) (BrokerJob, error)
	PollNativeImport(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, formats []string) ([]byte, error)
	ReportNativeImport(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, result compiler.NativeImportResult, digest string) error
}

func NewSharedBroker(store BrokerStore) (*Broker, error) {
	if store == nil {
		return nil, errUnavailable
	}
	return &Broker{store: store}, nil
}

func (b *Broker) sourcesFor(ctx context.Context, scope domain.NodeRecoveryScope, fence domain.AuthFencePreconditions) ([]string, bool, error) {
	if b.store != nil {
		return b.store.NativeImportSources(ctx, scope, fence)
	}
	formats, available := b.sources(scope)
	return formats, available, nil
}

func (b *Broker) enqueueFor(ctx context.Context, job browserJob) (browserJob, error) {
	if b.store == nil {
		return b.enqueue(job)
	}
	job, err := prepareBrowserJob(job)
	if err != nil {
		return browserJob{}, err
	}
	stored := BrokerJob{Scope: job.scope, Actor: job.actor, Resource: job.resource, Fence: job.fence, Task: job.task, Started: job.started.UTC(),
		ExpectedRevision: job.expectedRevision, Base: job.base, ReplaceRuleIDs: job.replaceRuleIDs}
	if err := b.store.EnqueueNativeImport(ctx, stored); err != nil {
		return browserJob{}, err
	}
	return job, nil
}

func (b *Broker) lookupFor(ctx context.Context, tenant, actor, id string) (browserJob, error) {
	if b.store == nil {
		return b.lookup(tenant, actor, id)
	}
	job, err := b.store.ReadNativeImportJob(ctx, tenant, actor, id)
	if err != nil {
		return browserJob{}, err
	}
	return browserJob{scope: job.Scope, actor: job.Actor, resource: job.Resource, fence: job.Fence, task: job.Task, started: job.Started,
		expectedRevision: job.ExpectedRevision, base: job.Base, replaceRuleIDs: job.ReplaceRuleIDs, result: job.Result, resultDigest: job.ResultDigest}, nil
}

func (b *Broker) claimFor(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, formats []string) ([]byte, error) {
	if b.store != nil {
		return b.store.PollNativeImport(ctx, scope, certificate, formats)
	}
	return b.claim(scope, certificate, formats)
}

func (b *Broker) reportFor(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, result compiler.NativeImportResult, encoded []byte) error {
	if b.store == nil {
		return b.report(scope, certificate, result, encoded)
	}
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return errInvalid
	}
	return b.store.ReportNativeImport(ctx, scope, certificate, result, shaDigest(encoded))
}
