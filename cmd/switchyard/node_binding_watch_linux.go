//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

type nodeBindingWatchConfig struct {
	Authority  blockAuthorityConfig `json:"authority"`
	ResourceID string               `json:"resourceId"`
	SigningKey string               `json:"signingKey"`
	Receipt    nodeReceiptEndpoint  `json:"receipt"`
	NFTPath    string               `json:"nftPath"`
	Lease      linuxnft.BlockLease  `json:"lease"`
	JournalDir string               `json:"journalDir"`
}

type nodeBindingWatchEvent struct {
	State          string `json:"state"`
	OperationID    string `json:"operationId,omitempty"`
	TargetRevision uint64 `json:"targetRevision,omitempty"`
}

type nodeBindingWatch struct {
	config               nodeBindingWatchConfig
	authority            *etcd.NodeBlockAuthority
	client               *clientv3.Client
	receiver             v1.RoutedReceiptServiceClient
	signer               domain.NodeRecoverySigner
	key                  ed25519.PrivateKey
	output               *json.Encoder
	last                 nodeBindingWatchEvent
	acknowledged         *domain.SignedRoleBindingInstallation
	observation          *domain.SignedRoleBindingObservation
	observedInstallation *domain.SignedRoleBindingInstallation
	lastObserved         time.Time
}

func runNodeBindingWatch(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-binding-watch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile singleArgument
	flags.Var(&configFile, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set {
		return errors.New("usage: switchyard node-binding-watch --config FILE")
	}
	var config nodeBindingWatchConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Authority.Intent.Root == "" || config.SigningKey == "" ||
		!domain.IsRoleBindingResourceID(config.ResourceID) || config.Lease.LeaseID != config.ResourceID {
		return errors.New("invalid private binding watch configuration")
	}
	connection, err := openNodeReceiptConnection(config.Receipt)
	if err != nil {
		return err
	}
	defer connection.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	boot, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	authority, client, closeAuthority, err := openActiveNodeAuthority(boot, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	scope := domain.NodeRecoveryScope{TenantID: config.Lease.TenantID, NodeID: config.Lease.NodeID, NamespaceID: config.Lease.Namespace}
	signer, err := authority.RoutedReceiptSigner(boot, scope)
	if err != nil {
		return err
	}
	key, err := readRoutedSigningKey(boot, authority, scope, config.SigningKey)
	if err != nil {
		return err
	}
	defer clear(key)
	cancel()
	w := nodeBindingWatch{config: config, authority: authority, client: client, receiver: v1.NewRoutedReceiptServiceClient(connection), signer: signer, key: key, output: json.NewEncoder(out)}
	for ctx.Err() == nil {
		if err := w.step(ctx); err != nil {
			return err
		}
		waitRoutedRetry(ctx, 2*time.Second)
	}
	return nil
}

func (w *nodeBindingWatch) emit(state string, p domain.RoleBindingPlanPermit) error {
	event := nodeBindingWatchEvent{State: state, OperationID: p.OperationID, TargetRevision: p.TargetRevision}
	if event == w.last {
		return nil
	}
	if err := w.output.Encode(event); err != nil {
		return err
	}
	w.last = event
	return nil
}

func (w *nodeBindingWatch) report(ctx context.Context, r domain.SignedRoleBindingInstallation) (bool, error) {
	p := r.Installation.Permit
	if w.acknowledged != nil && *w.acknowledged == r {
		return true, nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	call, cancel := context.WithTimeout(ctx, 8*time.Second)
	_, err = w.receiver.RecordRoleBindingReceipt(call, &v1.RecordRoleBindingReceiptRequest{SignedReceipt: raw})
	cancel()
	if err != nil {
		state := "receipt-unconfirmed"
		if status.Code(err) == codes.FailedPrecondition {
			state = "receipt-rejected"
		}
		return false, w.emit(state, p)
	}
	w.acknowledged = &r
	return true, w.emit("receipt-confirmed", p)
}

func (w *nodeBindingWatch) step(ctx context.Context) error {
	var empty domain.RoleBindingPlanPermit
	local, found, err := agent.ReadRoleBindingReceipt(w.config.JournalDir, w.config.ResourceID, w.config.Authority.Recovery.AuthorityID, w.signer)
	if err != nil {
		return w.emit("local-history-unavailable", empty)
	}
	if found {
		if _, err := w.report(ctx, local); err != nil {
			return err
		}
	}
	read, cancel := context.WithTimeout(ctx, 8*time.Second)
	current, err := w.receiver.CurrentRoleBinding(read, &v1.CurrentRoleBindingRequest{ResourceId: w.config.ResourceID})
	cancel()
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return w.emit("waiting", empty)
		}
		return w.emit("authority-unavailable", empty)
	}
	var p domain.RoleBindingPlanPermit
	if len(current.GetPermit()) > 16<<10 || json.Unmarshal(current.GetPermit(), &p) != nil {
		return w.emit("assignment-invalid", empty)
	}
	raw, _ := json.Marshal(p)
	if !bytes.Equal(raw, current.GetPermit()) || !p.Valid() || p.ResourceID != w.config.ResourceID || p.RecoveryScope() != w.signer.Scope ||
		p.AuthorityEpoch != w.config.Authority.Recovery.Epoch {
		return w.emit("assignment-invalid", empty)
	}
	if current.GetRecorded() {
		if !found || local.Installation.Permit != p {
			return w.emit("local-history-unavailable", p)
		}
		if w.acknowledged == nil || *w.acknowledged != local {
			return nil
		}
		return w.observe(ctx, local)
	}
	deadline, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	if !time.Now().Before(deadline) {
		if found && local.Installation.Permit == p {
			return w.reconcileExpired(ctx, local)
		}
		return w.emit("installation-unconfirmed", p)
	}
	if found && local.Installation.Permit == p {
		return nil // The original receipt has already been sent in this cycle.
	}
	apply, cancel := context.WithTimeout(ctx, 20*time.Second)
	authorize := func(ctx context.Context) (domain.RoleBindingAssignment, error) {
		return w.authority.ReadRoleBindingPlan(ctx, w.client, w.config.Authority.Intent.Root, p)
	}
	r, err := agent.ApplyRoleBinding(apply, w.config.JournalDir, w.config.NFTPath, w.config.Lease, w.config.Authority.Recovery.AuthorityID, w.signer, w.key, authorize)
	cancel()
	if err != nil {
		return w.emit("installation-unconfirmed", p)
	}
	_, err = w.report(ctx, r)
	return err
}

func (w *nodeBindingWatch) measure(ctx context.Context, proof domain.SignedRoleBindingInstallation, reconcileExpired bool) (domain.SignedRoleBindingObservation, error) {
	raw, err := json.Marshal(proof)
	if err != nil {
		return domain.SignedRoleBindingObservation{}, err
	}
	claim, cancel := context.WithTimeout(ctx, 8*time.Second)
	projection, err := w.receiver.ClaimRoleBindingObservation(claim, &v1.ClaimRoleBindingObservationRequest{
		SignedReceipt: raw, ReconcileExpiredInstallation: reconcileExpired,
	})
	cancel()
	if err != nil {
		return domain.SignedRoleBindingObservation{}, err
	}
	read, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return agent.ObserveRoleBinding(read, w.config.JournalDir, w.config.NFTPath, w.config.Lease, proof, projection.GetArtifact(), w.config.Authority.Recovery.AuthorityID, w.signer, w.key)
}

func (w *nodeBindingWatch) reconcileExpired(ctx context.Context, proof domain.SignedRoleBindingInstallation) error {
	p := proof.Installation.Permit
	if w.acknowledged != nil && *w.acknowledged == proof {
		return nil
	}
	sample, err := w.measure(ctx, proof, true)
	if err != nil || sample.Observation.State == domain.RoleBindingNativeUnknown {
		return w.emit("reconciliation-unavailable", p)
	}
	if sample.Observation.State != domain.RoleBindingNativeMatched {
		return w.emit("reconciliation-conflict", p)
	}
	raw, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	report, cancel := context.WithTimeout(ctx, 8*time.Second)
	_, err = w.receiver.RecordRoleBindingObservation(report, &v1.RecordRoleBindingObservationRequest{
		SignedObservation: raw, ReconcileExpiredInstallation: true,
	})
	cancel()
	if err != nil {
		return w.emit("reconciliation-unconfirmed", p)
	}
	w.acknowledged = &proof
	return w.emit("receipt-reconciled", p)
}

func (w *nodeBindingWatch) observe(ctx context.Context, proof domain.SignedRoleBindingInstallation) error {
	p := proof.Installation.Permit
	if w.observation != nil && w.observation.Observation.Installation != proof {
		w.observation = nil
	}
	if w.observation == nil {
		if w.observedInstallation != nil && *w.observedInstallation == proof && time.Since(w.lastObserved) < 10*time.Second {
			return nil
		}
		sample, err := w.measure(ctx, proof, false)
		if err != nil {
			return w.emit("native-observation-unavailable", p)
		}
		w.observation = &sample
	}
	raw, err := json.Marshal(w.observation)
	if err != nil {
		return err
	}
	report, cancel := context.WithTimeout(ctx, 8*time.Second)
	_, err = w.receiver.RecordRoleBindingObservation(report, &v1.RecordRoleBindingObservationRequest{SignedObservation: raw})
	cancel()
	if err != nil {
		if status.Code(err) == codes.FailedPrecondition {
			w.observation = nil
		}
		return w.emit("native-observation-unconfirmed", p)
	}
	w.lastObserved, _ = time.Parse(time.RFC3339Nano, w.observation.Observation.ObservedAt)
	w.observedInstallation = &proof
	w.observation = nil
	return w.emit("native-observation-recorded", p)
}
