//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

type openWrtFollowConfig struct {
	Authority         blockAuthorityConfig             `json:"authority"`
	Scope             domain.NodeRecoveryScope         `json:"scope"`
	Lease             domain.OpenWrtForwardLease       `json:"lease"`
	Management        openwrt.ManagementPath           `json:"management"`
	SigningKey        string                           `json:"signingKey"`
	Receipt           nodeReceiptEndpoint              `json:"receipt"`
	PolicyResourceID  string                           `json:"policyResourceId,omitempty"`
	PreparationLeases []domain.OpenWrtPolicyRouteLease `json:"preparationLeases,omitempty"`
	DevicePolicyModel *compiler.OpenWrtPolicyModel     `json:"devicePolicyModel,omitempty"`
}

type openWrtFollower struct {
	config    openWrtFollowConfig
	authority *etcd.NodeBlockAuthority
	feed      *etcd.OpenWrtPolicyFeed
	key       ed25519.PrivateKey
	receiver  v1.RoutedReceiptServiceClient
	output    *json.Encoder
}

type openWrtFollowEvent struct {
	State     string `json:"state"`
	WorkID    string `json:"workId,omitempty"`
	Revision  uint64 `json:"revision,omitempty"`
	Operation string `json:"operationId,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func runNodeOpenWrtFollow(args []string, out io.Writer) error {
	if os.Geteuid() != 0 {
		return agent.ErrOpenWrtOperation
	}
	flags := flag.NewFlagSet("node-openwrt-follow", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path singleArgument
	flags.Var(&path, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !path.set {
		return errors.New("usage: switchyard node-openwrt-follow --config FILE")
	}
	var config openWrtFollowConfig
	if readAuthorizeInput(path.value, &config, 256<<10) != nil || config.SigningKey == "" || !config.Lease.Valid() {
		return errors.New("invalid private OpenWrt follow configuration")
	}
	if config.DevicePolicyModel != nil && (config.PolicyResourceID == "" || config.DevicePolicyModel.Lease != config.Lease || len(config.PreparationLeases) == 0) {
		return errors.New("invalid private OpenWrt device policy template")
	}
	receiver, err := openNodeReceiptConnection(config.Receipt)
	if err != nil {
		return err
	}
	defer receiver.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	boot, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	authority, intent, closeAuthority, err := openActiveNodeAuthority(boot, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	feed, err := etcd.NewOpenWrtPolicyFeed(authority, intent, config.Authority.Intent.Root, config.Scope, config.Lease.LeaseID)
	if err != nil {
		return err
	}
	key, err := readRoutedSigningKey(boot, authority, config.Scope, config.SigningKey)
	if err != nil {
		return err
	}
	defer clear(key)
	cancel()
	follower := openWrtFollower{config: config, authority: authority, feed: feed, key: key,
		receiver: v1.NewRoutedReceiptServiceClient(receiver), output: json.NewEncoder(out)}

	watch, stopWatch := context.WithCancel(ctx)
	stopPreparation := startPolicyPreparationFollower(watch, follower.receiver, config.Scope, config.PolicyResourceID, key, follower.preparePolicy)
	defer stopPreparation()
	if model := config.DevicePolicyModel; model != nil {
		worker, stop := context.WithCancel(watch)
		done := make(chan struct{})
		go func() {
			defer close(done)
			var cached enrolledPolicyProof
			verify := func(ctx context.Context, challenge domain.DevicePolicyTargetChallenge, key ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error) {
				return agent.ReportableOpenWrtDevicePolicyTarget(ctx, challenge, *model, config.PreparationLeases, key)
			}
			for worker.Err() == nil {
				pollNodePolicyTarget(worker, follower.receiver, config.Scope, config.PolicyResourceID, nil, key, verify, &cached)
				waitRoutedRetry(worker, 3*time.Second)
			}
		}()
		defer func() { stop(); <-done }()
	}
	watchDone := make(chan error, 1)
	go func() {
		err := agent.WatchOpenWrtFW4(watch, func(message string) { fmt.Fprintln(os.Stderr, message) })
		watchDone <- err
		stopWatch()
	}()
	followErr := follower.run(watch)
	stopWatch()
	return errors.Join(followErr, <-watchDone)
}

func (w *openWrtFollower) preparePolicy(ctx context.Context, job domain.PolicyPreparationJob, resolved domain.ResolvedPolicy) ([]byte, string) {
	if len(job.DevicePolicy) != 0 {
		projection, err := compiler.DecodeDevicePolicyPreparation(job)
		if err != nil || projection.OpenWrt == nil || projection.OpenWrt.Model.Lease != w.config.Lease {
			return nil, "unsupported-capability"
		}
		preparation, err := agent.PrepareOpenWrtDevicePolicy(ctx, resolved, *projection.OpenWrt, job.BaseRevision != 0)
		if err != nil {
			return nil, "native-preflight-failed"
		}
		raw, err := json.Marshal(preparation)
		if err != nil {
			return nil, "native-preflight-failed"
		}
		return raw, ""
	}
	var baseline compiler.OpenWrtPolicyCapabilities
	if json.Unmarshal(job.Baseline.Capabilities.Content, &baseline) != nil || baseline.SchemaVersion != compiler.OpenWrtPolicyCapabilitiesSchema ||
		baseline.Model.Lease != w.config.Lease || baseline.Model.NodeID != w.config.Scope.NodeID ||
		baseline.Model.NamespaceID != w.config.Scope.NamespaceID || baseline.Model.OwnerTenant != w.config.Scope.TenantID {
		return nil, "unsupported-capability"
	}
	paths := slices.Concat(w.config.PreparationLeases, baseline.Preparation.Candidate.Paths)
	model, err := compiler.OpenWrtDNSPreparationModel(job, baseline)
	if err != nil {
		slog.Warn("OpenWrt DNS preparation model rejected", "job", job.JobID, "node", job.Scope.NodeID, "error", err)
		return nil, "unsupported-capability"
	}
	prepared, err := agent.PrepareOpenWrtPolicyCandidate(ctx, resolved, model, paths, baseline.Model.DNS)
	if err != nil {
		slog.Warn("OpenWrt native policy preparation failed", "job", job.JobID, "node", job.Scope.NodeID, "error", err)
		return nil, "native-preflight-failed"
	}
	prepared.DNSResolver = baseline.DNSResolver
	raw, err := json.Marshal(prepared)
	if err != nil {
		return nil, "native-preflight-failed"
	}
	return raw, ""
}

func (w *openWrtFollower) run(ctx context.Context) error {
	var last openWrtFollowEvent
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 6*time.Second)
		cursor, err := w.feed.Read(read)
		cancel()
		event := openWrtFollowEvent{State: "waiting"}
		delay := 10 * time.Second
		if err == nil && cursor.Permit != nil {
			p := *cursor.Permit
			event.WorkID, event.Revision, event.Operation = p.ReleaseWorkID, p.TargetRevision, p.OperationID
			if cursor.Receipt == nil {
				event.State = "reported"
				err = w.install(ctx, p)
				delay = time.Second
			} else {
				event.State, err = w.observe(ctx, *cursor.Receipt)
			}
		}
		if err != nil {
			event.State = "unavailable"
			event.Reason = openWrtFollowFailure(err)
			delay = 2 * time.Second
		}
		if ctx.Err() != nil {
			break
		}
		if event != last {
			if err := w.output.Encode(event); err != nil {
				return err
			}
			last = event
		}
		next, cancel := context.WithTimeout(ctx, delay)
		if cursor.Revision > 0 {
			err = w.feed.Wait(next, cursor.Revision)
			retry := err != nil && next.Err() == nil
			cancel()
			if retry {
				waitRoutedRetry(ctx, 250*time.Millisecond)
			}
		} else {
			<-next.Done()
			cancel()
		}
	}
	return nil
}

func openWrtFollowFailure(err error) string {
	switch {
	case errors.Is(err, etcd.ErrBlockPermit), errors.Is(err, etcd.ErrBlockRelease):
		return "assignment"
	case errors.Is(err, agent.ErrJournalBusy):
		return "device-busy"
	case errors.Is(err, agent.ErrOpenWrtWatch):
		return "local-recovery"
	case errors.Is(err, openwrt.ErrManagementPath):
		return "management-path"
	case errors.Is(err, openwrt.ErrChanged), errors.Is(err, openwrt.ErrFW4RoutedReadback):
		return "native-readback"
	default:
		return "operation"
	}
}

func (w *openWrtFollower) install(ctx context.Context, permit domain.InitialBlockPermit) error {
	return applyOpenWrtPolicyAndReport(ctx, w.config.Management, w.key, w.receiver, permit, w.authority.ActiveReceiptAuthority, func(ctx context.Context) (agent.OpenWrtPolicyAssignment, error) {
		authority, generation, err := w.authority.ActiveReceiptAuthority(ctx)
		if err != nil {
			return agent.OpenWrtPolicyAssignment{}, err
		}
		assigned, err := w.feed.ReadAssignment(ctx, permit)
		if err != nil {
			return agent.OpenWrtPolicyAssignment{}, err
		}
		native, err := compiler.VerifyScopedOpenWrtPolicyArtifact(assigned.Artifact, w.config.Scope, permit.PlanHash)
		if err != nil || native.Plan.Model.Lease != w.config.Lease {
			return agent.OpenWrtPolicyAssignment{}, etcd.ErrBlockRelease
		}
		return agent.OpenWrtPolicyAssignment{AuthorityID: authority, AuthorityGeneration: generation, Permit: permit, Plan: native.Plan}, nil
	})
}

func applyOpenWrtPolicyAndReport(ctx context.Context, management openwrt.ManagementPath, key ed25519.PrivateKey,
	receiver v1.RoutedReceiptServiceClient, permit domain.InitialBlockPermit,
	authority func(context.Context) (string, uint64, error), readAssignment func(context.Context) (agent.OpenWrtPolicyAssignment, error),
) error {
	apply, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	result, err := agent.ApplyOpenWrtPolicy(apply, management, readAssignment)
	if err != nil {
		return err
	}
	id, generation, err := authority(apply)
	if err != nil {
		return err
	}
	signed, err := signOpenWrtPolicyInstallation(id, generation, permit, result, key)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	report, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	_, err = receiver.RecordOpenWrtRoutedReceipt(report, &v1.RecordOpenWrtRoutedReceiptRequest{SignedReceipt: raw})
	return err
}

func (w *openWrtFollower) observe(ctx context.Context, installed domain.SignedOpenWrtRoutedInstallation) (string, error) {
	return observeOpenWrtPolicyAndReport(ctx, w.config.Management, w.key, w.receiver, installed)
}

func observeOpenWrtPolicyAndReport(ctx context.Context, management openwrt.ManagementPath, key ed25519.PrivateKey,
	receiver v1.RoutedReceiptServiceClient, installed domain.SignedOpenWrtRoutedInstallation,
) (string, error) {
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	i := installed.Installation
	nativeErr := agent.ObserveConfirmedOpenWrtPolicy(check, management, i)
	if errors.Is(nativeErr, agent.ErrJournalBusy) {
		return "", nativeErr
	}
	raw, err := json.Marshal(installed)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	proof, err := domain.SignOpenWrtPolicyReadiness(domain.OpenWrtPolicyReadiness{
		SchemaVersion: domain.OpenWrtPolicyReadinessVersion, AuthorityID: i.AuthorityID,
		AuthorityGeneration: i.AuthorityGeneration, Permit: i.Permit, ReceiptDigest: hex.EncodeToString(digest[:]),
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Matched: nativeErr == nil,
	}, key)
	if err != nil {
		return "", err
	}
	raw, err = json.Marshal(proof)
	if err != nil {
		return "", err
	}
	report, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	_, err = receiver.RecordOpenWrtPolicyReadiness(report, &v1.RecordOpenWrtPolicyReadinessRequest{SignedObservation: raw})
	return "ready", errors.Join(nativeErr, err)
}
