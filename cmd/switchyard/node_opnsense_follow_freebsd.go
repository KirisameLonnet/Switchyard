//go:build freebsd

package main

import (
	"bytes"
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
	"slices"
	"syscall"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

type opnsenseFollowConfig struct {
	Authority         blockAuthorityConfig        `json:"authority"`
	Scope             domain.NodeRecoveryScope    `json:"scope"`
	Leases            []domain.OPNsenseRuleLease  `json:"leases"`
	Management        opnsense.ManagementPath     `json:"management"`
	SigningKey        string                      `json:"signingKey"`
	Receipt           nodeReceiptEndpoint         `json:"receipt"`
	DevicePolicyModel *domain.OPNsensePolicyModel `json:"devicePolicyModel,omitempty"`
	PolicyResourceID  string                      `json:"policyResourceId,omitempty"`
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
	stopPreparation := startPolicyPreparationFollower(ctx, follower.receiver, config.Scope, config.PolicyResourceID, key, follower.preparePolicy)
	defer stopPreparation()
	if config.DevicePolicyModel != nil && config.PolicyResourceID != "" {
		worker, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			follower.verifyDevicePolicyTarget(worker)
		}()
		defer func() { stop(); <-done }()
	}
	return follower.run(ctx)
}

func (w *opnsenseFollower) verifyDevicePolicyTarget(ctx context.Context) {
	model := *w.config.DevicePolicyModel
	if model.TenantID != w.config.Scope.TenantID || model.NodeID != w.config.Scope.NodeID || model.NamespaceID != w.config.Scope.NamespaceID ||
		!slices.Contains(w.config.Leases, domain.OPNsenseRuleLease{UUID: model.Lease.AnchorUUID, Lease: model.Lease.ID}) {
		return
	}
	var observedID string
	var result []byte
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 6*time.Second)
		response, err := w.receiver.PollDevicePolicyTarget(read, &v1.PollDevicePolicyTargetRequest{ResourceId: w.config.PolicyResourceID})
		cancel()
		wire := response.GetChallenge()
		var challenge domain.DevicePolicyTargetChallenge
		if err == nil && len(wire) > 0 && len(wire) < 8<<10 && json.Unmarshal(wire, &challenge) == nil &&
			challenge.Scope == w.config.Scope && challenge.ResourceID == w.config.PolicyResourceID && challenge.LiveAt(time.Now()) {
			canonical, marshalErr := json.Marshal(challenge)
			if marshalErr == nil && bytes.Equal(wire, canonical) {
				if challenge.ID != observedID {
					preflight, stop := context.WithTimeout(ctx, 45*time.Second)
					proof, err := agent.ReportableOPNsenseDevicePolicyTarget(preflight, challenge, model, w.key)
					stop()
					if err == nil {
						result, _ = json.Marshal(proof)
						observedID = challenge.ID
					}
				}
				if observedID == challenge.ID && len(result) != 0 {
					report, stop := context.WithTimeout(ctx, 6*time.Second)
					_, _ = w.receiver.ReportDevicePolicyTarget(report, &v1.ReportDevicePolicyTargetRequest{SignedResult: result})
					stop()
				}
			}
		}
		waitRoutedRetry(ctx, 3*time.Second)
	}
}

func (w *opnsenseFollower) preparePolicy(ctx context.Context, job domain.PolicyPreparationJob, resolved domain.ResolvedPolicy) ([]byte, string) {
	if len(job.DevicePolicy) != 0 {
		projection, err := compiler.DecodeDevicePolicyPreparation(job)
		if err != nil || projection.OPNsense == nil {
			return nil, "unsupported-capability"
		}
		model := projection.OPNsense.Model
		lease := domain.OPNsenseRuleLease{UUID: model.Lease.AnchorUUID, Lease: model.Lease.ID}
		if !slices.Contains(w.config.Leases, lease) {
			return nil, "unsupported-capability"
		}
		preparation, err := agent.PrepareOPNsenseDevicePolicy(ctx, resolved, *projection.OPNsense, job.BaseRevision != 0)
		if err != nil {
			return nil, "native-preflight-failed"
		}
		raw, err := json.Marshal(compiler.OPNsensePolicyCapabilities{SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema, Preparation: preparation})
		if err != nil {
			return nil, "native-preflight-failed"
		}
		return raw, ""
	}
	var baseline compiler.OPNsensePolicyCapabilities
	if json.Unmarshal(job.Baseline.Capabilities.Content, &baseline) != nil || baseline.SchemaVersion != compiler.OPNsensePolicyCapabilitiesSchema {
		return nil, "unsupported-capability"
	}
	model := baseline.Preparation.Program.Model
	lease := domain.OPNsenseRuleLease{UUID: model.Lease.AnchorUUID, Lease: model.Lease.ID}
	if model.TenantID != w.config.Scope.TenantID || model.NodeID != w.config.Scope.NodeID ||
		model.NamespaceID != w.config.Scope.NamespaceID || !slices.Contains(w.config.Leases, lease) {
		return nil, "unsupported-capability"
	}
	var prepared domain.OPNsensePolicyPreparation
	var err error
	if len(job.OPNsenseDNSGroups) != 0 || baseline.Preparation.Program.DNS != nil {
		var program domain.OPNsensePolicyProgram
		program, err = compiler.OPNsenseDNSPreparationProgram(job, baseline)
		if err == nil {
			prepared, err = opnsense.PreparePolicyDNS(ctx, program, baseline.Preparation.Program.DNS)
		}
	} else {
		prepared, err = agent.PrepareOPNsensePolicyCandidate(ctx, resolved, model)
	}
	if err != nil {
		return nil, opnsensePolicyPreparationFailure(err)
	}
	raw, err := json.Marshal(compiler.OPNsensePolicyCapabilities{SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema, Preparation: prepared})
	if err != nil {
		return nil, "native-preflight-failed"
	}
	return raw, ""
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
	return w.policyRunner().install(ctx, req, func(ctx context.Context) (etcd.OPNsenseAssignment, error) {
		return w.authority.ReadOPNsensePlan(ctx, w.intent, w.config.Authority.Intent.Root, req)
	})
}

func (w *opnsenseFollower) observe(ctx context.Context, req etcd.OPNsensePlanRequest) (string, error) {
	return w.policyRunner().observe(ctx, func(ctx context.Context) (etcd.ConfirmedOPNsenseAssignment, error) {
		return w.authority.ReadConfirmedOPNsensePlan(ctx, w.intent, w.config.Authority.Intent.Root, req)
	})
}

type opnsensePolicyRunner struct {
	authority  string
	management opnsense.ManagementPath
	key        ed25519.PrivateKey
	signer     domain.NodeRecoverySigner
	receiver   v1.RoutedReceiptServiceClient
}

func (w *opnsenseFollower) policyRunner() opnsensePolicyRunner {
	return opnsensePolicyRunner{authority: w.config.Authority.Recovery.AuthorityID, management: w.config.Management,
		key: w.key, signer: w.signer, receiver: w.receiver}
}

func (w opnsensePolicyRunner) install(ctx context.Context, req etcd.OPNsensePlanRequest,
	readAssignment func(context.Context) (etcd.OPNsenseAssignment, error),
) error {
	// The node still honors the signed permit deadline. DNS successors
	// may also need to wait for PF to release a retired rule generation.
	read, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	receipt, found, err := agent.ReadOPNsenseReceipt()
	if err != nil {
		return err
	}
	if found {
		previousAuthority := receipt.Installation.AuthorityID
		if previousAuthority == "" {
			previousAuthority = w.authority
		}
		if receipt.Verify(previousAuthority, w.signer) != nil || receipt.Installation.Permit.NodeFence > req.NodeFence {
			return domain.ErrOPNsenseReceipt
		}
		if receipt.Installation.Permit.NodeFence == req.NodeFence && previousAuthority == w.authority {
			p := receipt.Installation.Permit
			if p.OperationID != req.OperationID || p.ExpectedCurrentRevision != req.ExpectedCurrentRevision || !reflect.DeepEqual(p.Leases, req.Leases) {
				return domain.ErrOPNsenseReceipt
			}
			return w.reportReceipt(ctx, receipt)
		}
	}
	var permit domain.OPNsensePlanPermit
	result, err := agent.ApplyOPNsenseGateway(read, w.management, func(ctx context.Context) (agent.OPNsenseAssignment, error) {
		assignment, err := readAssignment(ctx)
		if err != nil {
			return agent.OPNsenseAssignment{}, err
		}
		permit = assignment.Permit
		scoped, err := scopedOPNsenseAssignment(assignment)
		if err != nil {
			return agent.OPNsenseAssignment{}, err
		}
		scoped.AuthorityID = w.authority
		return scoped, nil
	})
	if err != nil {
		return err
	}
	receipt, err = signOPNsenseApply(w.authority, permit, result, w.key)
	if err != nil {
		return err
	}
	if err := agent.PersistOPNsenseReceipt(receipt); err != nil {
		return err
	}
	return w.reportReceipt(ctx, receipt)
}

func (w opnsensePolicyRunner) reportReceipt(ctx context.Context, receipt domain.SignedOPNsenseInstallation) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	report, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	_, err = w.receiver.RecordOPNsenseReceipt(report, &v1.RecordOPNsenseReceiptRequest{SignedReceipt: raw})
	return err
}

func (w opnsensePolicyRunner) observe(ctx context.Context, readAssignment func(context.Context) (etcd.ConfirmedOPNsenseAssignment, error)) (string, error) {
	read, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var receipt domain.SignedOPNsenseInstallation
	result, err := agent.ObserveConfirmedOPNsenseGateway(read, w.management, func(ctx context.Context) (agent.OPNsenseConfirmation, error) {
		confirmed, err := readAssignment(ctx)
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
	value, err := signOPNsenseCurrent(w.authority, receipt, result, w.key)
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

func (w opnsensePolicyRunner) reportConflict(ctx context.Context, receipt domain.SignedOPNsenseInstallation, conflict opnsense.GatewayObservationConflict) error {
	if err := receipt.Verify(w.authority, w.signer); err != nil {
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
