//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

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
		receiver: v1.NewRoutedReceiptServiceClient(receiver), key: key, output: json.NewEncoder(out)}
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
	output    *json.Encoder
	lastEvent nodeRoutedWatchEvent
	confirmed string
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

func waitRoutedRetry(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (w *nodeRoutedWatch) reconcile(ctx context.Context, request *etcd.RoutedPlanRequest) (time.Duration, error) {
	const poll = 20 * time.Second
	const retry = 2 * time.Second
	if request == nil {
		w.pending = nil
		return poll, w.emit(nodeRoutedWatchEvent{State: "waiting"})
	}
	id := request.OperationID
	if id == w.confirmed {
		return poll, nil
	}
	if w.pending == nil || w.pending.Installation.Permit.OperationID != id {
		w.pending = nil
		apply, cancel := context.WithTimeout(ctx, 18*time.Second)
		receipt, err := w.apply(apply, *request)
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
		return retry, w.emit(nodeRoutedWatchEvent{State: "receipt-unconfirmed", OperationID: id, TargetRevision: p.TargetRevision})
	}
	w.pending, w.confirmed = nil, id
	return poll, w.emit(nodeRoutedWatchEvent{State: "confirmed", OperationID: id, TargetRevision: p.TargetRevision})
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
