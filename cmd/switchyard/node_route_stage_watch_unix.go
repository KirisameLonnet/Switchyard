//go:build linux || freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

type nodeStageHandler struct {
	stage   domain.NativeStage
	prepare func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey, func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error)
	observe func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey, func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)) (domain.SignedRouteStageObservation, error)
}

// nodeStageLocalInstalls is the shared record of activations whose local
// OUTPUT policy has already been installed in this process.
type nodeStageLocalInstalls struct {
	installed map[string]bool
}

func (r *nodeStageLocalInstalls) done(operationID string) bool {
	if r == nil {
		return false
	}
	return r.installed[operationID]
}

func (r *nodeStageLocalInstalls) mark(operationID string) {
	if r == nil {
		return
	}
	if r.installed == nil {
		r.installed = make(map[string]bool, 4)
	}
	r.installed[operationID] = true
}

type nodeStageEvent struct {
	Stage          domain.NativeStage       `json:"stage"`
	OperationID    string                   `json:"operationId,omitempty"`
	State          string                   `json:"state"`
	OfflineRestore *nodeStageOfflineRestore `json:"offlineRestore,omitempty"`
	LocalPolicy    string                   `json:"localPolicy,omitempty"`
	permit         *domain.RouteStagePermit
	reason         string
	denied         bool
	// reported is when this state was last written out. It is bookkeeping for
	// the reminder and never part of the state comparison.
	reported time.Time
}

// routeStageReminderInterval bounds how long an unchanged unavailable stage
// stays silent.
const routeStageReminderInterval = 30 * time.Minute

// nodeStageOfflineRestore marks a normal post-recovery report whose native
// state was reinstalled by the boot-time offline restore.
type nodeStageOfflineRestore struct {
	WorkID           string `json:"workId"`
	Revision         uint64 `json:"revision"`
	PlanHash         string `json:"planHash"`
	GuardDigest      string `json:"guardSha256"`
	ClassifierDigest string `json:"classifierSha256"`
	ObservedAt       string `json:"observedAt"`
}

type nodeStageFollowConfig struct {
	authority      blockAuthorityConfig
	scope          domain.NodeRecoveryScope
	receiver       nodeReceiptEndpoint
	platform       string
	failureJournal string
	handlers       []nodeStageHandler
	guard          func(context.Context, v1.RoutedReceiptServiceClient, domain.RouteStagePermit, ed25519.PrivateKey) error
	recover        func(context.Context, domain.NodeRecoveryScope, ed25519.PrivateKey) (bool, error)
	recoverReceipt func(context.Context, v1.RoutedReceiptServiceClient, ed25519.PrivateKey) (domain.RouteStagePermit, error)
	protect        func(context.Context, v1.RoutedReceiptServiceClient, domain.RouteStagePermit, ed25519.PrivateKey) (string, error)
	retirePeer     func(context.Context, v1.RoutedReceiptServiceClient, ed25519.PrivateKey) (bool, error)
	offlineRestore func(string, ed25519.PrivateKey) *nodeStageOfflineRestore
	// localPolicy installs the node's own OUTPUT classification after the
	// activation is confirmed. nil means this platform installs none.
	localPolicy  *domain.LinuxLocalPolicy
	installLocal func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey) error
	// localInstalls remembers the activations whose local policy was already
	// installed, so a stable poll does not rewrite the OUTPUT chain. The
	// pointer is shared by every pass; a per-call copy would forget it.
	localInstalls *nodeStageLocalInstalls
	// readinessBurst finalizes every shared-measurement readiness stage in one
	// burst after the per-handler pass (nil = sequential handlers, unchanged).
	readinessBurst func(context.Context, v1.RoutedReceiptServiceClient, nodeStageFollowConfig, ed25519.PrivateKey,
		reportNodeStageFailure, map[domain.NativeStage]nodeStageEvent, *json.Encoder) error
}

func runNodeStageFollow(command string, args []string, out io.Writer,
	load func(string, string) (nodeStageFollowConfig, error),
) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, signKey, managementFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&signKey, "sign-key", "")
	usage := "usage: switchyard " + command + " --config FILE --sign-key FILE"
	if command == "node-opnsense-follow-stages" {
		flags.Var(&managementFile, "management", "")
		usage += " [--management FILE]"
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set {
		return errors.New(usage)
	}
	config, err := load(configFile.value, managementFile.value)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	boot, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	authority, _, closeAuthority, err := openActiveNodeAuthority(boot, config.authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	key, err := readRoutedSigningKey(boot, authority, config.scope, signKey.value)
	if err != nil {
		return err
	}
	defer clear(key)
	connection, err := openNodeReceiptConnection(config.receiver)
	if err != nil {
		return err
	}
	defer connection.Close()
	cancel()
	return followNodeRouteStages(ctx, v1.NewRoutedReceiptServiceClient(connection), config, key, out)
}

func followNodeRouteStages(ctx context.Context, receiver v1.RoutedReceiptServiceClient,
	config nodeStageFollowConfig, key ed25519.PrivateKey, out io.Writer,
) error {
	tick := time.NewTicker(routeStagePollInterval)
	defer tick.Stop()
	encoder := json.NewEncoder(out)
	last := make(map[domain.NativeStage]nodeStageEvent, len(config.handlers))
	var previousFallback codes.Code
	var denied time.Duration
	var replay nodeStageFailureReplay
	for ctx.Err() == nil {
		if err := followNodeRouteStagePass(ctx, receiver, config, key, last, encoder, &replay); err != nil {
			return err
		}
		if config.platform == "opnsense" {
			if replay.wait(ctx) {
				continue
			}
			waitNodeRouteStage(ctx, receiver, config.scope, last, &previousFallback, &denied, routeStagePollInterval)
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
	return nil
}

func followNodeRouteStagePass(ctx context.Context, receiver v1.RoutedReceiptServiceClient, config nodeStageFollowConfig,
	key ed25519.PrivateKey, last map[domain.NativeStage]nodeStageEvent, encoder *json.Encoder, replay *nodeStageFailureReplay,
) error {
	if config.retirePeer != nil {
		handled, err := config.retirePeer(ctx, receiver, key)
		if err != nil && ctx.Err() == nil {
			slog.Warn("OpenWrt PF retirement peer phase", "result", status.Code(err).String())
		}
		if handled || err != nil {
			return nil
		}
	}
	if replay.drain(ctx, receiver, config.failureJournal, config.scope, key) {
		return nil
	}
	reportFailure := replay.reporter(receiver, config.failureJournal, key)
	for _, handler := range config.handlers {
		timeout := 7 * time.Second
		switch {
		case handler.stage == domain.ProtectIngress && config.platform == "opnsense":
			// PF protection saves the model, reloads the filter, drains old
			// states and reads it back under the same permit.
			timeout = 35 * time.Second
		case handler.stage == domain.ActivateIngress && (config.recoverReceipt != nil || config.platform == "openwrt"):
			timeout = 35 * time.Second
		case handler.stage == domain.ActivateIngress:
			timeout = 24 * time.Second
		case handler.stage == domain.PrepareReturn && config.platform == "openwrt":
			// This proof checks native forwarding and the upstream return
			// receipts in the same attempt.
			timeout = 14 * time.Second
		}
		phase, cancel := context.WithTimeout(ctx, timeout)
		event := followNodeRouteStage(phase, receiver, config, handler, key, reportFailure)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if event.Stage == domain.ActivateIngress && (event.State == "confirmed" || event.State == "observed") &&
			config.installLocal != nil && event.permit != nil && !config.localInstalls.done(event.OperationID) {
			// A recorded activation installs the local policy that reuses its
			// published selector groups. Failure is reported, never hidden.
			phase, cancel := context.WithTimeout(ctx, 12*time.Second)
			installErr := config.installLocal(phase, *event.permit, key)
			cancel()
			if installErr != nil {
				event.State = "local-policy-failed"
				event.reason = installErr.Error()
			} else {
				config.localInstalls.mark(event.OperationID)
				event.LocalPolicy = "installed"
			}
		}
		if event.Stage == domain.ActivateIngress && (event.State == "observed" || event.State == "confirmed") &&
			config.offlineRestore != nil {
			event.OfflineRestore = config.offlineRestore(event.OperationID, key)
		}
		// The marker is reporting metadata, not part of the stage state. Keep
		// it out of the deduplication key so a stable report is emitted once.
		comparable := event
		comparable.OfflineRestore = nil
		comparable.permit = nil
		previous := last[handler.stage]
		reported := previous.reported
		previous.reported = time.Time{}
		if comparable != previous || event.State == "unavailable" && time.Since(reported) >= routeStageReminderInterval {
			if event.State == "unavailable" && event.reason != "" {
				log.Printf("route stage unavailable: platform=%s stage=%s operation=%s reason=%s", config.platform, event.Stage, event.OperationID, event.reason)
			}
			if err := encoder.Encode(event); err != nil {
				return err
			}
			comparable.reported = time.Now()
			last[handler.stage] = comparable
		}
		if !replay.retryAt.IsZero() {
			break
		}
	}
	if config.readinessBurst != nil && ctx.Err() == nil && replay.retryAt.IsZero() {
		if err := config.readinessBurst(ctx, receiver, config, key, reportFailure, last, encoder); err != nil && ctx.Err() == nil {
			slog.Warn("route stage readiness burst", "result", err.Error())
		}
	}
	return nil
}

func followNodeRouteStage(ctx context.Context, receiver v1.RoutedReceiptServiceClient, config nodeStageFollowConfig,
	handler nodeStageHandler, key ed25519.PrivateKey, reportFailure reportNodeStageFailure,
) nodeStageEvent {
	event := nodeStageEvent{Stage: handler.stage, State: "unavailable"}
	if handler.stage == domain.ActivateIngress && config.recover != nil {
		restored, err := config.recover(ctx, config.scope, key)
		if err != nil {
			event.reason = err.Error()
			return event
		}
		if restored {
			event.State = "restored"
			return event
		}
	}
	current, err := discoverNodeRouteStage(ctx, receiver, config.scope, config.platform, handler.stage)
	if status.Code(err) == codes.NotFound && handler.stage == domain.ActivateIngress && config.recoverReceipt != nil {
		current.Permit, err = config.recoverReceipt(ctx, receiver, key)
	}
	if err != nil {
		event.reason = err.Error()
		event.denied = status.Code(err) == codes.PermissionDenied
		if status.Code(err) == codes.NotFound {
			event.State = "awaiting-permit"
		}
		return event
	}
	permit := current.Permit
	event.OperationID = permit.OperationID
	ctx, done := observability.Begin(ctx, "agent", string(handler.stage), trace.SpanKindInternal)
	observability.OperationID(ctx, permit.OperationID)
	defer func() { done(err) }()
	if current.Recorded {
		active := permit
		event.permit = &active
		var protectionErr error
		if handler.stage == domain.ActivateIngress && config.protect != nil {
			_, guardErr := config.protect(ctx, receiver, permit, key)
			if guardErr != nil && status.Code(guardErr) != codes.NotFound {
				protectionErr = guardErr
			}
		}
		err = refreshFollowedRouteStage(ctx, receiver, config, handler, permit, key)
		var conflict *agent.ObservedRouteStageConflict
		if err == nil && protectionErr == nil {
			event.State = "observed"
		} else if errors.As(err, &conflict) {
			event.State = "conflicted"
		}
		if err == nil {
			err = protectionErr
		}
	} else {
		err = reportNodeRouteStageReceipt(ctx, receiver, permit, io.Discard,
			func(ctx context.Context, authorize func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error) {
				return handler.prepare(ctx, permit, key, authorize)
			}, reportFailure)
		if err == nil {
			event.State = "confirmed"
		}
	}
	if event.State == "unavailable" && err != nil {
		event.reason = err.Error()
	}
	return event
}

func refreshFollowedRouteStage(ctx context.Context, receiver v1.RoutedReceiptServiceClient, config nodeStageFollowConfig,
	handler nodeStageHandler, permit domain.RouteStagePermit, key ed25519.PrivateKey,
) error {
	if handler.stage == domain.ProtectIngress && config.guard != nil {
		active, err := discoverNodeRouteStage(ctx, receiver, config.scope, config.platform, domain.ActivateIngress)
		if err != nil && status.Code(err) != codes.NotFound {
			return err
		}
		if err == nil && active.Recorded {
			pin, exists := active.Permit.LocalProtectionPin()
			if !exists || pin.Identity != permit.Target || pin.AttemptFence != permit.AttemptFence ||
				active.Permit.Assignment != permit.Assignment {
				return domain.ErrRouteStageObservation
			}
			return config.guard(ctx, receiver, active.Permit, key)
		}
	}
	return reportNodeRouteStageObservation(ctx, receiver, io.Discard,
		func(authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)) (domain.SignedRouteStageObservation, error) {
			return handler.observe(ctx, permit, key, authorize)
		})
}
