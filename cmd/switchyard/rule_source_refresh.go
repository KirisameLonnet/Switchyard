package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/rulesource"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/rulesourcerefresh"
)

const (
	maxRuleSourceRefreshTargets = 64
	ruleSourceRefreshPoll       = 15 * time.Second
	ruleSourceRefreshLeaseTTL   = 45 * time.Second
)

// serveRuleSourceRefreshTarget mirrors a periodic IP rule-source fetch. The
// source itself stays a registered object-library source; this only adds
// transport and publication policy.
type serveRuleSourceRefreshTarget struct {
	TenantID        string `json:"tenantId"`
	LibraryID       string `json:"libraryId"`
	SourceID        string `json:"sourceId"`
	URL             string `json:"url"`
	IntervalSeconds int64  `json:"intervalSeconds"`
	Mode            string `json:"mode"`
	DropPercent     int    `json:"dropPercent,omitempty"`
}

func (t serveRuleSourceRefreshTarget) target() rulesourcerefresh.Target {
	drop := t.DropPercent
	if drop == 0 {
		drop = domain.RuleSourceRefreshDefaultDropPercent
	}
	return rulesourcerefresh.Target{TenantID: t.TenantID, LibraryID: t.LibraryID, SourceID: t.SourceID,
		URL: t.URL, Interval: time.Duration(t.IntervalSeconds) * time.Second, Mode: t.Mode, DropPercent: drop}
}

// serveRuleSourceRefreshConfig is the in-process fetch loop configuration.
type serveRuleSourceRefreshConfig struct {
	RuleSourceHosts []string                       `json:"ruleSourceHosts,omitempty"`
	Targets         []serveRuleSourceRefreshTarget `json:"targets"`
	// ServiceActor is the control-plane identity that publishes the advanced
	// library and each following policy. It must hold the ordinary intent
	// commit and read grants; leave it empty to fetch versions only.
	ServiceActor string `json:"serviceActor,omitempty"`
}

// ruleSourceRefreshConfig is the private operator CLI form, which also names
// the intent and recovery authorities.
type ruleSourceRefreshConfig struct {
	Intent          serveETCD                      `json:"etcd"`
	Recovery        serveRecovery                  `json:"recoveryAuthority"`
	RuleSourceHosts []string                       `json:"ruleSourceHosts,omitempty"`
	Targets         []serveRuleSourceRefreshTarget `json:"targets"`
}

// validateRuleSourceRefresh rejects duplicates and unapproved origins before
// any listener or loop starts.
func validateRuleSourceRefresh(targets []serveRuleSourceRefreshTarget, hosts []string) ([]rulesourcerefresh.Target, error) {
	if len(targets) > maxRuleSourceRefreshTargets {
		return nil, errors.New("too many rule-source refresh targets")
	}
	if len(targets) != 0 && len(hosts) == 0 {
		return nil, errors.New("rule-source refresh requires at least one approved origin host")
	}
	approved := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		name, err := compiler.NormalizeDNSName(host)
		if err != nil {
			return nil, errors.New("invalid approved rule-source origin host")
		}
		approved[name] = true
	}
	result := make([]rulesourcerefresh.Target, 0, len(targets))
	seen := make(map[domain.RuleSourceRefreshScope]bool, len(targets))
	for _, raw := range targets {
		target := raw.target()
		if !target.Valid() {
			return nil, fmt.Errorf("invalid rule-source refresh target %q", raw.SourceID)
		}
		u, err := parseRuleSourceTargetHost(target.URL)
		if err != nil || !approved[u] {
			return nil, fmt.Errorf("rule-source refresh target %q is outside the approved origins", raw.SourceID)
		}
		if seen[target.Scope()] {
			return nil, fmt.Errorf("duplicate rule-source refresh target %q", raw.SourceID)
		}
		seen[target.Scope()] = true
		result = append(result, target)
	}
	if len(result) != 0 {
		if _, err := rulesource.NewHTTPSFetcher(hosts, nil); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func parseRuleSourceTargetHost(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	return compiler.NormalizeDNSName(parsed.Hostname())
}

// startRuleSourceRefresh runs the single-fetch loop under an etcd lease. Only
// the replica holding the lease fetches; others idle without a second copy of
// the loop.
func startRuleSourceRefresh(ctx context.Context, follow rulesourcerefresh.FollowStore, targets []rulesourcerefresh.Target, hosts []string, publisher *rulesourcerefresh.CommitPublisher, actor string) (*sync.WaitGroup, error) {
	var workers sync.WaitGroup
	if len(targets) == 0 {
		return &workers, nil
	}
	fetcher, err := rulesource.NewHTTPSFetcher(hosts, nil)
	if err != nil {
		return nil, err
	}
	sourceStore, ok := follow.(rulesourcerefresh.Store)
	if !ok || follow == nil {
		return nil, errors.New("rule-source refresh requires the intent store")
	}
	service, err := rulesourcerefresh.New(sourceStore, fetcher)
	if err != nil {
		return nil, err
	}
	if actor != "" && publisher != nil {
		service, err = service.WithPropagation(follow, *publisher, actor)
		if err != nil {
			return nil, err
		}
	}
	leaseStore, ok := follow.(*etcd.Store)
	if !ok {
		return nil, errors.New("rule-source refresh requires the etcd coordination store")
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return nil, errors.New("rule-source refresh requires a host identity")
	}
	lease, err := leaseStore.NewRuleSourceRefreshLease(fmt.Sprintf("%s-%d", hostname, os.Getpid()), ruleSourceRefreshLeaseTTL)
	if err != nil {
		return nil, err
	}
	scheduler, err := rulesourcerefresh.NewScheduler(service, targets, lease, ruleSourceRefreshPoll)
	if err != nil {
		return nil, err
	}
	workers.Go(func() {
		defer func() {
			resign, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = lease.Resign(resign)
		}()
		scheduler.Run(ctx)
	})
	return &workers, nil
}

func runRefreshRuleSource(args []string) error {
	usage := errors.New("usage: switchyard refresh-rule-source --config FILE")
	flags := flag.NewFlagSet("refresh-rule-source", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile singleArgument
	flags.Var(&configFile, "config", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set {
		return usage
	}
	var config ruleSourceRefreshConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private rule-source refresh configuration")
	}
	targets, err := validateRuleSourceRefresh(config.Targets, config.RuleSourceHosts)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	fetcher, err := rulesource.NewHTTPSFetcher(config.RuleSourceHosts, nil)
	if err != nil {
		return err
	}
	service, err := rulesourcerefresh.New(store, fetcher)
	if err != nil {
		return err
	}
	// A one-shot refresh shares the loop's lease so an operator command and the
	// serving replica never fetch the same source at the same time.
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return errors.New("rule-source refresh requires a host identity")
	}
	lease, err := store.NewRuleSourceRefreshLease(fmt.Sprintf("%s-%d", hostname, os.Getpid()), ruleSourceRefreshLeaseTTL)
	if err != nil {
		return err
	}
	if leader, err := lease.TryLead(ctx); err != nil || !leader {
		return errors.New("another replica currently holds the rule-source refresh lease")
	}
	defer func() {
		resign, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = lease.Resign(resign)
	}()
	type outcome struct {
		Scope      domain.RuleSourceRefreshScope `json:"scope"`
		Outcome    string                        `json:"outcome"`
		Fault      string                        `json:"fault,omitempty"`
		Prefixes   int                           `json:"prefixes,omitempty"`
		Generation uint64                        `json:"generation,omitempty"`
		Added      int                           `json:"added,omitempty"`
		Removed    int                           `json:"removed,omitempty"`
		Error      string                        `json:"error,omitempty"`
	}
	results := make([]outcome, 0, len(targets))
	var failures []error
	for _, target := range targets {
		record, err := service.Refresh(ctx, target)
		item := outcome{Scope: target.Scope()}
		if attempt := record.LastAttempt; attempt != nil {
			item.Outcome, item.Fault, item.Prefixes, item.Generation = attempt.Outcome, attempt.Fault, attempt.Prefixes, attempt.Generation
		}
		if candidate := record.Candidate; candidate != nil {
			item.Added, item.Removed = candidate.Diff.Added, candidate.Diff.Removed
		} else if attempt := record.LastAttempt; attempt != nil && attempt.Diff != nil {
			item.Added, item.Removed = attempt.Diff.Added, attempt.Diff.Removed
		}
		if err != nil {
			item.Error = err.Error()
			if !errors.Is(err, rulesourcerefresh.ErrFetchRejected) && !errors.Is(err, rulesourcerefresh.ErrSourceUnregistered) {
				failures = append(failures, err)
			}
		}
		results = append(results, item)
	}
	if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
		return err
	}
	return errors.Join(failures...)
}

func runRuleSourceRefreshStatus(args []string) error {
	usage := errors.New("usage: switchyard rule-source-refresh-status --config FILE [--source TENANT/LIBRARY/SOURCE]")
	flags := flag.NewFlagSet("rule-source-refresh-status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, source singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&source, "source", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set {
		return usage
	}
	var config ruleSourceRefreshConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private rule-source refresh configuration")
	}
	targets, err := validateRuleSourceRefresh(config.Targets, config.RuleSourceHosts)
	if err != nil {
		return err
	}
	if source.set {
		tenant, rest, ok := strings.Cut(source.value, "/")
		library, sourceID, ok2 := strings.Cut(rest, "/")
		if !ok || !ok2 || strings.Contains(sourceID, "/") {
			return errors.New("invalid rule-source reference")
		}
		scope := domain.RuleSourceRefreshScope{TenantID: tenant, LibraryID: library, SourceID: sourceID}
		targets = slices.DeleteFunc(targets, func(target rulesourcerefresh.Target) bool { return target.Scope() != scope })
		if len(targets) != 1 {
			return errors.New("the requested source is not a configured refresh target")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	service, err := rulesourcerefresh.New(store, nil)
	if err != nil {
		return err
	}
	results := make([]ruleSourceRefreshStatus, 0, len(targets))
	for _, target := range targets {
		record, err := service.Status(ctx, target.Scope())
		if err != nil {
			return err
		}
		item := ruleSourceRefreshStatus{Scope: target.Scope(), LastAttempt: record.LastAttempt}
		if record.Candidate != nil {
			item.Candidate = &ruleSourceCandidateStatus{Sha256: record.Candidate.Source.UpstreamDigest,
				Prefixes: len(record.Candidate.Source.Prefixes), Diff: record.Candidate.Diff, StagedAt: record.Candidate.StagedAt}
		}
		results = append(results, item)
	}
	return json.NewEncoder(os.Stdout).Encode(results)
}

// ruleSourceRefreshStatus is the operator view of one target.
type ruleSourceRefreshStatus struct {
	Scope       domain.RuleSourceRefreshScope    `json:"scope"`
	LastAttempt *domain.RuleSourceRefreshAttempt `json:"lastAttempt,omitempty"`
	Candidate   *ruleSourceCandidateStatus       `json:"candidate,omitempty"`
}

type ruleSourceCandidateStatus struct {
	Sha256   string                       `json:"sha256"`
	Prefixes int                          `json:"prefixes"`
	Diff     domain.RuleSourceRefreshDiff `json:"diff"`
	StagedAt string                       `json:"stagedAt"`
}

func runConfirmRuleSource(args []string) error {
	usage := errors.New("usage: switchyard confirm-rule-source --config FILE --source TENANT/LIBRARY/SOURCE --sha256 DIGEST")
	flags := flag.NewFlagSet("confirm-rule-source", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, source, digest singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&source, "source", "")
	flags.Var(&digest, "sha256", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !source.set || !digest.set {
		return usage
	}
	tenant, rest, ok := strings.Cut(source.value, "/")
	if !ok {
		return errors.New("invalid rule-source reference")
	}
	library, sourceID, ok := strings.Cut(rest, "/")
	if !ok || strings.Contains(sourceID, "/") {
		return errors.New("invalid rule-source reference")
	}
	scope := domain.RuleSourceRefreshScope{TenantID: tenant, LibraryID: library, SourceID: sourceID}
	if !scope.Valid() {
		return errors.New("invalid rule-source reference")
	}
	var config ruleSourceRefreshConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private rule-source refresh configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	service, err := rulesourcerefresh.New(store, nil)
	if err != nil {
		return err
	}
	generation, err := service.Confirm(ctx, scope, digest.value)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Generation uint64 `json:"generation"`
	}{generation})
}

func newRuleSourceRefreshPreparer(store *etcd.Store, authz *authorizer.Authorizer) func(context.Context, controller.PreviewIntentRequest) error {
	return func(ctx context.Context, request controller.PreviewIntentRequest) error {
		if store == nil || authz == nil {
			return controller.ErrServiceNotConfigured
		}
		grant, err := authz.AuthorizeCommit(ctx, request.ActorID, request.TenantID, request.ResourceID)
		if err != nil {
			return err
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
			TenantID: request.TenantID, ResourceID: request.ResourceID,
			ActorID: request.ActorID, Operation: controller.CommitIntentOperation,
		}, grant.Decision)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(request.Candidate)
		opSum := sha256.Sum256([]byte("switchyard.rule-source-prep.v1\x00" + request.TenantID + "\x00" +
			request.ResourceID + "\x00" + strconv.FormatUint(request.ExpectedRevision, 10) + "\x00" + hex.EncodeToString(sum[:])))
		operationID := "prep-" + hex.EncodeToString(opSum[:])
		commit := controller.AtomicCommit{
			TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: request.ActorID,
			ExpectedRevision: request.ExpectedRevision, Content: request.Candidate, AuthorizationFence: fence,
		}
		view, err := store.StartAutomatedPolicyPreparation(ctx, commit, operationID)
		if err != nil {
			return err
		}
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			switch view.State {
			case "ready":
				return nil
			case "failed":
				return fmt.Errorf("native policy preparation failed: %s", view.FailureCode)
			case "expired":
				return errors.New("native policy preparation expired")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
			view, err = store.GetPolicyPreparation(ctx, commit, view.JobID)
			if err != nil {
				return err
			}
		}
	}
}

func newRuleSourceRefreshDraftSyncer(store *etcd.Store, authz *authorizer.Authorizer) func(context.Context, rulesourcerefresh.FollowingPolicy, []byte, string) error {
	return func(ctx context.Context, policy rulesourcerefresh.FollowingPolicy, content []byte, actor string) error {
		if store == nil || authz == nil || policy.DraftRevision == 0 || len(content) == 0 {
			return nil
		}
		// Tenant ID is carried inside the canonical intent JSON.
		var doc struct {
			TenantID string `json:"tenantId"`
		}
		if json.Unmarshal(content, &doc) != nil || doc.TenantID == "" {
			return nil
		}
		grant, err := authz.AuthorizeCommit(ctx, actor, doc.TenantID, policy.ResourceID)
		if err != nil {
			return err
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{
			TenantID: doc.TenantID, ResourceID: policy.ResourceID,
			ActorID: actor, Operation: controller.CommitIntentOperation,
		}, grant.Decision)
		if err != nil {
			return err
		}
		_, err = store.UpdatePolicyPackageDraft(ctx, actor, fence, domain.PolicyPackageUpdate{
			TenantID:         doc.TenantID,
			ResourceID:       policy.ResourceID,
			ExpectedRevision: policy.DraftRevision,
			ExpectedDigest:   policy.DraftDigest,
			Draft:            content,
		}, controller.CurrentIntentRecord{})
		return err
	}
}
