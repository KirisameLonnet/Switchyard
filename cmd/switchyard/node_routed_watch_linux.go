//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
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
	Authority    blockAuthorityConfig     `json:"authority"`
	Scope        domain.NodeRecoveryScope `json:"scope"`
	EgressLeases []string                 `json:"egressLeases"`
	SigningKey   string                   `json:"signingKey"`
	Receipt      nodeReceiptEndpoint      `json:"receipt"`
	agent.RoutedExecutor
}

type nodeRoutedWatchEvent struct {
	State          string `json:"state"`
	OperationID    string `json:"operationId,omitempty"`
	TargetRevision uint64 `json:"targetRevision,omitempty"`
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
	if !readRoutedNodeConfig(configFile.value, &config) || config.Authority.Intent.Root == "" || config.SigningKey == "" ||
		config.Leases.Prerouting.TenantID != config.Scope.TenantID || config.Leases.Forwarding.TenantID != config.Scope.TenantID {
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
	config    nodeRoutedWatchConfig
	authority *etcd.NodeBlockAuthority
	client    *clientv3.Client
	feed      *etcd.RoutedNodeFeed
	receiver  v1.RoutedReceiptServiceClient
	key       ed25519.PrivateKey
	signer    domain.NodeRecoverySigner
	output    *json.Encoder
	lastEvent nodeRoutedWatchEvent
	confirmed *etcd.RoutedPlanRequest
	pending   *domain.SignedRoutedInstallation
}

func (w *nodeRoutedWatch) run(ctx context.Context) error {
	for ctx.Err() == nil {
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
	if found && receiptMatchesRequest(stored.Installation.Permit, request) {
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
