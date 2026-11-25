//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/signal"
	"reflect"
	"strconv"
	"syscall"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type nodeReceiptEndpoint struct {
	Address  string `json:"address"`
	CAPEM    string `json:"caPem"`
	CertFile string `json:"clientCertFile"`
	KeyFile  string `json:"clientKeyFile"`
}

type nodeRoutedWatchConfig struct {
	Authority              blockAuthorityConfig     `json:"authority"`
	Scope                  domain.NodeRecoveryScope `json:"scope"`
	EgressLeases           []string                 `json:"egressLeases"`
	SigningKey             string                   `json:"signingKey"`
	Receipt                nodeReceiptEndpoint      `json:"receipt"`
	DependencyConflictHold bool                     `json:"dependencyConflictHold,omitempty"`
	agent.RoutedExecutor
}

type nodeRoutedWatchEvent struct {
	State          string `json:"state"`
	OperationID    string `json:"operationId,omitempty"`
	TargetRevision uint64 `json:"targetRevision,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

func runNodeRoutedWatch(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-routed-watch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile singleArgument
	flags.Var(&configFile, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set {
		return errors.New("usage: switchyard node-routed-watch --config FILE")
	}
	var config nodeRoutedWatchConfig
	if !readRoutedWatchConfig(configFile.value, &config) || config.Authority.Intent.Root == "" || config.SigningKey == "" {
		return errors.New("invalid private routed watch configuration")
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
	authority, client, closeAuthority, err := openActiveNodeAuthority(boot, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	feed, err := etcd.NewRoutedNodeFeed(authority, client, config.Authority.Intent.Root, config.Scope,
		domain.RoutedPlanLeases{Prerouting: config.Leases.Prerouting.LeaseID,
			Forwarding: config.Leases.Forwarding.LeaseID, Egresses: config.EgressLeases})
	if err != nil {
		return err
	}
	key, err := readRoutedSigningKey(boot, authority, config.Scope, config.SigningKey)
	if err != nil {
		return err
	}
	defer clear(key)
	cancel()
	watch := nodeRoutedWatch{config: config, authority: authority, client: client, feed: feed,
		receiver: v1.NewRoutedReceiptServiceClient(receiver), key: key, output: json.NewEncoder(out),
		signer: domain.NodeRecoverySigner{Scope: config.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}}
	return watch.run(ctx)
}

func readRoutedWatchConfig(path string, config *nodeRoutedWatchConfig) bool {
	if !readRoutedNodeConfig(path, config) {
		return false
	}
	p, f, scope := config.Leases.Prerouting, config.Leases.Forwarding, config.Scope
	return p.TenantID == scope.TenantID && p.NodeID == scope.NodeID && p.Namespace == scope.NamespaceID &&
		f.TenantID == scope.TenantID && f.NodeID == scope.NodeID && f.Namespace == scope.NamespaceID
}

func openNodeReceiptConnection(config nodeReceiptEndpoint) (*grpc.ClientConn, error) {
	host, port, addressErr := net.SplitHostPort(config.Address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if addressErr != nil || host == "" || portErr != nil || number == 0 {
		return nil, errors.New("invalid routed receipt service address")
	}
	transport, err := etcdClientTLS(serveETCD{CAPEM: config.CAPEM, CertFile: config.CertFile, KeyFile: config.KeyFile})
	if err != nil {
		return nil, errors.New("invalid routed receipt service credentials")
	}
	return grpc.NewClient("passthrough:///"+config.Address, grpc.WithTransportCredentials(credentials.NewTLS(transport)))
}

type nodeRoutedWatch struct {
	config           nodeRoutedWatchConfig
	authority        *etcd.NodeBlockAuthority
	client           *clientv3.Client
	feed             *etcd.RoutedNodeFeed
	receiver         v1.RoutedReceiptServiceClient
	key              ed25519.PrivateKey
	signer           domain.NodeRecoverySigner
	output           *json.Encoder
	lastEvent        nodeRoutedWatchEvent
	lastAudit        agent.RoutedLocalObservation
	reportedConflict string
	confirmed        *etcd.RoutedPlanRequest
	pending          *domain.SignedRoutedInstallation
}

func (w *nodeRoutedWatch) run(ctx context.Context) error {
	for ctx.Err() == nil {
		paused, err := w.observe(ctx)
		if err != nil {
			return err
		}
		if err := w.reportConflict(ctx); err != nil {
			return err
		}
		if paused {
			waitRoutedRetry(ctx, 2*time.Second)
			continue
		}
		read, cancel := context.WithTimeout(ctx, 10*time.Second)
		cursor, err := w.feed.Read(read)
		cancel()
		if err != nil {
			if err := w.emit(nodeRoutedWatchEvent{State: "authority-unavailable"}); err != nil {
				return err
			}
			waitRoutedRetry(ctx, time.Second)
			continue
		}
		delay, err := w.reconcile(ctx, cursor.Pending)
		if err != nil {
			return err
		}
		if w.lastAudit.TargetRevision != 0 || w.confirmed != nil {
			delay = min(delay, 4*time.Second)
		}
		wake, stop := context.WithTimeout(ctx, delay)
		err = w.feed.Wait(wake, cursor.Revision)
		interrupted := err != nil && wake.Err() == nil
		stop()
		if interrupted {
			waitRoutedRetry(ctx, 250*time.Millisecond)
		}
	}
	return nil
}

func (w *nodeRoutedWatch) reportConflict(ctx context.Context) error {
	audit := w.lastAudit
	if (audit.State != agent.RoutedOwnershipConflicted && audit.State != agent.RoutedDependencyHeld) ||
		audit.ConflictDigest == "" || audit.ConflictDigest == w.reportedConflict {
		return nil
	}
	authority := w.config.Authority.Recovery.AuthorityID
	history, found, err := w.config.ReadRoutedReceipt()
	p := history.Installation.Permit
	if err != nil || !found || history.Verify(authority, w.signer) != nil ||
		p.OperationID != audit.OperationID || p.TargetRevision != audit.TargetRevision {
		return nil
	}
	receipt, err := json.Marshal(history)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(receipt)
	signed, err := domain.SignRoutedConflict(domain.RoutedConflictObservation{SchemaVersion: domain.RoutedConflictVersion,
		AuthorityID: authority, Permit: p, ReceiptDigest: hex.EncodeToString(digest[:]), NativeDigest: audit.ConflictDigest, Reason: audit.Reason}, w.key)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	report, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if _, err := w.receiver.RecordRoutedConflict(report, &v1.RecordRoutedConflictRequest{SignedConflict: raw}); err != nil {
		return w.emit(nodeRoutedWatchEvent{State: "conflict-report-unconfirmed", OperationID: p.OperationID,
			TargetRevision: p.TargetRevision, Reason: status.Code(err).String()})
	}
	w.reportedConflict = audit.ConflictDigest
	return w.emit(nodeRoutedWatchEvent{State: "conflict-reported", OperationID: p.OperationID, TargetRevision: p.TargetRevision})
}

func (w *nodeRoutedWatch) observe(ctx context.Context) (bool, error) {
	var holdErr error
	if w.config.DependencyConflictHold {
		verify, cancel := context.WithTimeout(ctx, 8*time.Second)
		// An unavailable authority cannot substantiate a dependency conflict.
		// The following readback still evaluates the durable local checkpoint.
		holdErr = w.config.HoldRoutedDependency(verify, w.feed.ReadDependencyConflict)
		cancel()
	}
	read, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	audit, err := w.config.ObserveRouted(read)
	paused := err != nil || audit.State == agent.RoutedOwnershipConflicted
	if err != nil {
		audit = agent.RoutedLocalObservation{State: agent.RoutedObservationUnknown, Reason: "local-journal-unavailable"}
	} else if holdErr != nil && audit.State == agent.RoutedObserved {
		audit.State, audit.Reason = agent.RoutedObservationUnknown, "dependency-hold-unverified"
	}
	if audit == w.lastAudit {
		return paused, nil
	}
	previous := w.lastAudit.State
	w.lastAudit = audit
	state := string(audit.State)
	switch audit.State {
	case agent.RoutedNotObserved:
		return paused, nil
	case agent.RoutedObserved:
		if previous != agent.RoutedObservationUnknown && previous != agent.RoutedOwnershipConflicted && previous != agent.RoutedPathChanged &&
			previous != agent.RoutedDependencyHeld {
			return paused, nil
		}
		state = "observation-restored"
	}
	return paused, w.output.Encode(nodeRoutedWatchEvent{State: state, OperationID: audit.OperationID,
		TargetRevision: audit.TargetRevision, Reason: audit.Reason})
}

func (w *nodeRoutedWatch) reconcile(ctx context.Context, request *etcd.RoutedPlanRequest) (time.Duration, error) {
	const poll = 20 * time.Second
	const retry = 2 * time.Second
	if request == nil {
		w.pending = nil
		return poll, w.emit(nodeRoutedWatchEvent{State: "waiting"})
	}
	id := request.OperationID
	if w.confirmed != nil && reflect.DeepEqual(*w.confirmed, *request) {
		return poll, nil
	}
	if w.pending == nil || !receiptMatchesRequest(w.pending.Installation.Permit, *request) {
		w.pending = nil
		apply, cancel := context.WithTimeout(ctx, 18*time.Second)
		receipt, err := w.localReceipt(apply, *request)
		cancel()
		if err != nil {
			return retry, w.emit(nodeRoutedWatchEvent{State: "installation-unconfirmed", OperationID: id})
		}
		w.pending = &receipt
	}
	p := w.pending.Installation.Permit
	raw, err := json.Marshal(w.pending)
	if err != nil {
		return retry, err
	}
	report, cancel := context.WithTimeout(ctx, 12*time.Second)
	_, err = w.receiver.RecordRoutedReceipt(report, &v1.RecordRoutedReceiptRequest{SignedReceipt: raw})
	cancel()
	if err != nil {
		if status.Code(err) == codes.FailedPrecondition {
			return poll, w.emit(nodeRoutedWatchEvent{State: "receipt-rejected", OperationID: id, TargetRevision: p.TargetRevision})
		}
		return retry, w.emit(nodeRoutedWatchEvent{State: "receipt-unconfirmed", OperationID: id, TargetRevision: p.TargetRevision})
	}
	w.pending, w.confirmed = nil, request
	return poll, w.emit(nodeRoutedWatchEvent{State: "confirmed", OperationID: id, TargetRevision: p.TargetRevision})
}

func receiptMatchesRequest(permit domain.RoutedPlanPermit, request etcd.RoutedPlanRequest) bool {
	return permit.TenantID == request.TenantID && permit.NodeID == request.NodeID && permit.NamespaceID == request.NamespaceID &&
		permit.OperationID == request.OperationID && permit.ScopedOperation == request.ScopedOperation && permit.NodeFence == request.NodeFence &&
		permit.ExpectedCurrentRevision == request.ExpectedCurrentRevision && reflect.DeepEqual(permit.Leases, request.Leases)
}

func (w *nodeRoutedWatch) localReceipt(ctx context.Context, request etcd.RoutedPlanRequest) (domain.SignedRoutedInstallation, error) {
	stored, found, err := w.config.ReadRoutedReceipt()
	if err != nil {
		return domain.SignedRoutedInstallation{}, err
	}
	exact := found && receiptMatchesRequest(stored.Installation.Permit, request)
	if exact {
		if err := stored.Verify(w.config.Authority.Recovery.AuthorityID, w.signer); err != nil {
			return domain.SignedRoutedInstallation{}, err
		}
		expires, err := time.Parse(time.RFC3339, stored.Installation.Permit.ExpiresAt)
		if err != nil {
			return domain.SignedRoutedInstallation{}, domain.ErrRoutedReceipt
		}
		if !time.Now().Before(expires) {
			return stored, nil
		}
	}
	receipt, err := w.apply(ctx, request)
	if err != nil {
		p := stored.Installation.Permit
		if exact && p.ScopedOperation && p.ExpectedCurrentRevision == 0 && errors.Is(err, etcd.ErrRoutedPermit) {
			observed, observeErr := w.config.ObserveRouted(ctx)
			if observeErr == nil && observed.State == agent.RoutedObserved &&
				observed.OperationID == p.OperationID && observed.TargetRevision == p.TargetRevision {
				return stored, nil
			}
		}
		return domain.SignedRoutedInstallation{}, err
	}
	if err := w.config.PersistRoutedReceipt(receipt); err != nil {
		return domain.SignedRoutedInstallation{}, err
	}
	return receipt, nil
}

func (w *nodeRoutedWatch) apply(ctx context.Context, request etcd.RoutedPlanRequest) (domain.SignedRoutedInstallation, error) {
	result, err := w.config.ApplyRouted(ctx, func(ctx context.Context) (agent.RoutedAssignment, error) {
		a, err := w.authority.ReadRoutedPlan(ctx, w.client, w.config.Authority.Intent.Root, request)
		return agent.RoutedAssignment{Permit: a.Permit, Program: a.Artifact.Plan.Program}, err
	})
	if err != nil {
		return domain.SignedRoutedInstallation{}, err
	}
	return signRoutedReceipt(w.config.Authority.Recovery.AuthorityID, result, w.key)
}

func (w *nodeRoutedWatch) emit(event nodeRoutedWatchEvent) error {
	if event == w.lastEvent {
		return nil
	}
	w.lastEvent = event
	return w.output.Encode(event)
}
