//go:build freebsd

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
	"os"
	"os/signal"
	"reflect"
	"syscall"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

type opnsenseFollowConfig struct {
	Authority  blockAuthorityConfig       `json:"authority"`
	Scope      domain.NodeRecoveryScope   `json:"scope"`
	Leases     []domain.OPNsenseRuleLease `json:"leases"`
	Management opnsense.ManagementPath    `json:"management"`
	SigningKey string                     `json:"signingKey"`
	Receipt    nodeReceiptEndpoint        `json:"receipt"`
}

type opnsenseFollowEvent struct {
	State       string `json:"state"`
	OperationID string `json:"operationId,omitempty"`
	NodeFence   uint64 `json:"nodeFence,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type opnsenseFollower struct {
	config    opnsenseFollowConfig
	authority *etcd.NodeBlockAuthority
	intent    *clientv3.Client
	feed      *etcd.OPNsenseNodeFeed
	key       ed25519.PrivateKey
	signer    domain.NodeRecoverySigner
	receiver  v1.RoutedReceiptServiceClient
	output    *json.Encoder
}

func runNodeOPNsenseFollow(args []string, out io.Writer) error {
	if os.Geteuid() != 0 {
		return agent.ErrOPNsenseNode
	}
	flags := flag.NewFlagSet("node-opnsense-follow", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path singleArgument
	flags.Var(&path, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !path.set {
		return errors.New("usage: switchyard node-opnsense-follow --config FILE")
	}
	var config opnsenseFollowConfig
	if readAuthorizeInput(path.value, &config, 256<<10) != nil || config.SigningKey == "" || config.Authority.Intent.Root == "" {
		return errors.New("invalid private OPNsense follow configuration")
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
	feed, err := etcd.NewOPNsenseNodeFeed(authority, intent, config.Authority.Intent.Root, config.Scope, config.Leases)
	if err != nil {
		return err
	}
	key, err := readRoutedSigningKey(boot, authority, config.Scope, config.SigningKey)
	if err != nil {
		return err
	}
	defer clear(key)
	cancel()
	follower := opnsenseFollower{config: config, authority: authority, intent: intent, feed: feed,
		key: key, signer: domain.NodeRecoverySigner{Scope: config.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))},
		receiver: v1.NewRoutedReceiptServiceClient(receiver), output: json.NewEncoder(out)}
	return follower.run(ctx)
}

func (w *opnsenseFollower) run(ctx context.Context) error {
	var last opnsenseFollowEvent
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 6*time.Second)
		cursor, err := w.feed.Read(read)
		cancel()
		event := opnsenseFollowEvent{State: "waiting"}
		delay := 10 * time.Second
		if err == nil && cursor.Request != nil {
			req := *cursor.Request
			event.OperationID, event.NodeFence = req.OperationID, req.NodeFence
			if cursor.Confirmed {
				event.State, err = w.observe(ctx, req)
			} else {
				err = w.install(ctx, req)
				event.State = "reported"
				delay = time.Second
			}
		}
		if err != nil {
			event.State, event.Reason = "unavailable", err.Error()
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
		next, stop := context.WithTimeout(ctx, delay)
		if cursor.Revision > 0 {
			err := w.feed.Wait(next, cursor.Revision)
			retry := err != nil && next.Err() == nil
			stop()
			if retry {
				waitRoutedRetry(ctx, 250*time.Millisecond)
			}
		} else {
			<-next.Done()
			stop()
		}
	}
	return nil
}

func (w *opnsenseFollower) install(ctx context.Context, req etcd.OPNsensePlanRequest) error {
	read, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	auth := w.config.Authority
	receipt, found, err := agent.ReadOPNsenseReceipt()
	if err != nil {
		return err
	}
	if found {
		if receipt.Verify(auth.Recovery.AuthorityID, w.signer) != nil || receipt.Installation.Permit.NodeFence > req.NodeFence {
			return domain.ErrOPNsenseReceipt
		}
		if receipt.Installation.Permit.NodeFence == req.NodeFence {
			p := receipt.Installation.Permit
			if p.OperationID != req.OperationID || p.ExpectedCurrentRevision != req.ExpectedCurrentRevision || !reflect.DeepEqual(p.Leases, req.Leases) {
				return domain.ErrOPNsenseReceipt
			}
			return w.reportReceipt(ctx, receipt)
		}
	}
	var permit domain.OPNsensePlanPermit
	result, err := agent.ApplyOPNsenseGateway(read, w.config.Management, func(ctx context.Context) (agent.OPNsenseAssignment, error) {
		assignment, err := w.authority.ReadOPNsensePlan(ctx, w.intent, auth.Intent.Root, req)
		if err != nil {
			return agent.OPNsenseAssignment{}, err
		}
		permit = assignment.Permit
		return scopedOPNsenseAssignment(assignment)
	})
	if err != nil {
		return err
	}
	receipt, err = signOPNsenseApply(auth.Recovery.AuthorityID, permit, result, w.key)
	if err != nil {
		return err
	}
	if err := agent.PersistOPNsenseReceipt(receipt); err != nil {
		return err
	}
	return w.reportReceipt(ctx, receipt)
}

func (w *opnsenseFollower) reportReceipt(ctx context.Context, receipt domain.SignedOPNsenseInstallation) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	report, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	_, err = w.receiver.RecordOPNsenseReceipt(report, &v1.RecordOPNsenseReceiptRequest{SignedReceipt: raw})
	return err
}

func (w *opnsenseFollower) observe(ctx context.Context, req etcd.OPNsensePlanRequest) (string, error) {
	auth := w.config.Authority
	read, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var receipt domain.SignedOPNsenseInstallation
	result, err := agent.ObserveConfirmedOPNsenseGateway(read, w.config.Management, func(ctx context.Context) (agent.OPNsenseConfirmation, error) {
		confirmed, err := w.authority.ReadConfirmedOPNsensePlan(ctx, w.intent, auth.Intent.Root, req)
		if err != nil {
			return agent.OPNsenseConfirmation{}, err
		}
		receipt = confirmed.Receipt
		scope, err := scopedOPNsenseAssignment(confirmed.OPNsenseAssignment)
		return agent.OPNsenseConfirmation{Assignment: scope, Receipt: receipt}, err
	})
	if err != nil {
		var conflict *opnsense.GatewayObservationConflict
		if errors.As(err, &conflict) {
			return "conflicted", w.reportConflict(ctx, receipt, *conflict)
		}
		return "", err
	}
	value, err := signOPNsenseCurrent(auth.Recovery.AuthorityID, receipt, result, w.key)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	report, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	_, err = w.receiver.RecordOPNsenseReadiness(report, &v1.RecordOPNsenseReadinessRequest{SignedObservation: raw})
	return "ready", err
}

func (w *opnsenseFollower) reportConflict(ctx context.Context, receipt domain.SignedOPNsenseInstallation, conflict opnsense.GatewayObservationConflict) error {
	if err := receipt.Verify(w.config.Authority.Recovery.AuthorityID, w.signer); err != nil {
		return err
	}
	p := receipt.Installation.Permit
	installed, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(installed)
	signed, err := domain.SignOPNsenseConflict(domain.OPNsenseConflict{SchemaVersion: domain.OPNsenseConflictVersion,
		AuthorityID: receipt.Installation.AuthorityID, Permit: p, ReceiptDigest: hex.EncodeToString(digest[:]), NativeDigest: conflict.Digest,
		Reason: domain.OPNsenseConflictGateway, ObservedAt: conflict.ObservedAt.Format(time.RFC3339Nano)}, w.key)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	report, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	_, err = w.receiver.RecordOPNsenseConflict(report, &v1.RecordOPNsenseConflictRequest{SignedConflict: raw})
	return err
}
