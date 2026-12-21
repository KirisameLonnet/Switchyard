//go:build freebsd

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
	"net/netip"
	"os"
	"os/signal"
	"reflect"
	"syscall"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func runNodeOPNsenseInspect(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard node-opnsense-inspect --inventory | --gateway NAME [--rule UUID --lease ID] | --return-destination IP")
	flags := flag.NewFlagSet("node-opnsense-inspect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var gateway, rule, lease, returnDestination singleArgument
	var inventory bool
	flags.BoolVar(&inventory, "inventory", false, "")
	flags.Var(&gateway, "gateway", "")
	flags.Var(&rule, "rule", "")
	flags.Var(&lease, "lease", "")
	flags.Var(&returnDestination, "return-destination", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
		(!inventory && gateway.set == returnDestination.set) || inventory && (gateway.set || returnDestination.set || rule.set || lease.set) || rule.set != lease.set || rule.set && !gateway.set {
		return usage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	if inventory {
		root := uint32(0)
		collector := agent.OPNsenseInventoryCollector{ExpectedJailID: &root}
		census, err := collector.Collect(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(struct {
			SchemaVersion string `json:"schemaVersion"`
			Collector     struct {
				ExpectedJailID uint32 `json:"expectedJailId"`
			} `json:"collector"`
			Census agent.NativeInventoryCensus `json:"census"`
		}{"switchyard.opnsense-inventory-census.v1", struct {
			ExpectedJailID uint32 `json:"expectedJailId"`
		}{0}, census})
	}
	if returnDestination.set {
		destination, err := netip.ParseAddr(returnDestination.value)
		if err != nil {
			return usage
		}
		observation, err := opnsense.ObserveReturnRoute(ctx, destination)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(observation)
	}
	if rule.set {
		evidence, err := opnsense.ObserveScopedRule(ctx, rule.value, lease.value, gateway.value)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(evidence)
	}
	capabilities, err := opnsense.Observe(ctx, gateway.value)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(capabilities)
}

func runNodeOPNsensePrepare(args []string, out io.Writer) error {
	var options nodeOPNsensePrepareOptions
	config, err := readNodeOPNsensePlanConfig("node-opnsense-prepare", args, &options)
	if err != nil {
		return err
	}
	var management opnsense.ManagementPath
	if options.managementFile.set && readAuthorizeInput(options.managementFile.value, &management, 128<<10) != nil {
		return opnsense.ErrManagementPath
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	authority, intent, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	assignment, err := authority.ReadOPNsensePlan(ctx, intent, config.Authority.Intent.Root, config.Request)
	if err != nil {
		return err
	}
	scoped, err := scopedOPNsenseAssignment(assignment)
	if err != nil {
		return err
	}
	var managementDigest string
	if options.managementFile.set {
		managementDigest, err = opnsense.ObserveManagementPath(ctx, management, scoped.DataDevices)
		if err != nil {
			return err
		}
	}
	prepared, err := opnsense.PrepareGatewayBatch(ctx, scoped.Rules)
	if err != nil {
		return err
	}
	if options.verifyIngress {
		if err := opnsense.VerifyIngressBoundary(ctx, scoped.Ingress, scoped.Rules); err != nil {
			return err
		}
	}
	if options.managementFile.set {
		after, err := opnsense.ObserveManagementPath(ctx, management, scoped.DataDevices)
		if err != nil || after != managementDigest {
			return opnsense.ErrManagementPath
		}
	}
	current, err := authority.ReadOPNsensePlan(ctx, intent, config.Authority.Intent.Root, config.Request)
	if err != nil || !reflect.DeepEqual(current, assignment) {
		return etcd.ErrOPNsensePermit
	}
	return json.NewEncoder(out).Encode(struct {
		PlanHash         string                      `json:"planHash"`
		NodeFence        uint64                      `json:"nodeFence"`
		Revision         uint64                      `json:"revision"`
		Gateway          opnsense.GatewayPreparation `json:"gatewayPreparation"`
		ManagementDigest string                      `json:"managementPathSha256,omitempty"`
		IngressVerified  bool                        `json:"ingressRulesVerified,omitempty"`
	}{assignment.Permit.PlanHash, assignment.Permit.NodeFence, assignment.Permit.TargetRevision, prepared, managementDigest, options.verifyIngress})
}

func runNodeOPNsenseApply(args []string, out io.Writer) error {
	var options nodeOPNsensePrepareOptions
	config, err := readNodeOPNsensePlanConfig("node-opnsense-apply", args, &options)
	if err != nil {
		return err
	}
	var management opnsense.ManagementPath
	if readAuthorizeInput(options.managementFile.value, &management, 128<<10) != nil {
		return opnsense.ErrManagementPath
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	authority, intent, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	var signingKey ed25519.PrivateKey
	if options.signingKey.set {
		signingKey, err = readRoutedSigningKey(ctx, authority, config.Request.NodeRecoveryScope, options.signingKey.value)
		if err != nil {
			return err
		}
		defer clear(signingKey)
	}
	var permit domain.OPNsensePlanPermit
	read := func(ctx context.Context) (agent.OPNsenseAssignment, error) {
		assignment, err := authority.ReadOPNsensePlan(ctx, intent, config.Authority.Intent.Root, config.Request)
		if err != nil {
			return agent.OPNsenseAssignment{}, err
		}
		permit = assignment.Permit
		scoped, err := scopedOPNsenseAssignment(assignment)
		if err != nil {
			return agent.OPNsenseAssignment{}, err
		}
		scoped.AuthorityID = config.Authority.Recovery.AuthorityID
		return scoped, nil
	}
	result, err := agent.ApplyOPNsenseGateway(ctx, management, read)
	if err != nil {
		return err
	}
	if signingKey != nil {
		receipt, err := signOPNsenseApply(config.Authority.Recovery.AuthorityID, permit, result, signingKey)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(receipt)
	}
	return json.NewEncoder(out).Encode(result)
}

func signOPNsenseApply(authority string, permit domain.OPNsensePlanPermit, result agent.OPNsenseInstallResult, key ed25519.PrivateKey) (domain.SignedOPNsenseInstallation, error) {
	if result.PlanHash != permit.PlanHash || result.OperationID != permit.OperationID ||
		result.TargetRevision != permit.TargetRevision || result.NodeFence != permit.NodeFence {
		return domain.SignedOPNsenseInstallation{}, domain.ErrOPNsenseReceipt
	}
	return domain.SignOPNsenseInstallation(domain.OPNsenseInstallation{
		SchemaVersion: domain.OPNsenseReceiptVersion, AuthorityID: authority, Permit: permit,
		RulesDigest: result.RulesDigest, ManagementDigest: result.Management,
	}, key)
}

func runNodeOPNsenseWatch(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: switchyard node-opnsense-watch")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return agent.WatchOPNsenseGateway(ctx, func(message string) { fmt.Fprintln(out, message) })
}

func runNodeOPNsenseObserve(args []string, out io.Writer) error {
	var options nodeOPNsensePrepareOptions
	config, err := readNodeOPNsensePlanConfig("node-opnsense-observe", args, &options)
	if err != nil {
		return err
	}
	var management opnsense.ManagementPath
	if readAuthorizeInput(options.managementFile.value, &management, 128<<10) != nil {
		return opnsense.ErrManagementPath
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	authority, intent, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	var key ed25519.PrivateKey
	if options.signingKey.set {
		key, err = readRoutedSigningKey(ctx, authority, config.Request.NodeRecoveryScope, options.signingKey.value)
		if err != nil {
			return err
		}
		defer clear(key)
	}
	var installed domain.SignedOPNsenseInstallation
	result, err := agent.ObserveConfirmedOPNsenseGateway(ctx, management, func(ctx context.Context) (agent.OPNsenseConfirmation, error) {
		confirmed, err := authority.ReadConfirmedOPNsensePlan(ctx, intent, config.Authority.Intent.Root, config.Request)
		if err != nil {
			return agent.OPNsenseConfirmation{}, err
		}
		scoped, err := scopedOPNsenseAssignment(confirmed.OPNsenseAssignment)
		installed = confirmed.Receipt
		return agent.OPNsenseConfirmation{Assignment: scoped, Receipt: confirmed.Receipt}, err
	})
	if err != nil {
		return err
	}
	if key != nil {
		value, err := signOPNsenseCurrent(config.Authority.Recovery.AuthorityID, installed, result, key)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(value)
	}
	return json.NewEncoder(out).Encode(result)
}

func signOPNsenseCurrent(authority string, installed domain.SignedOPNsenseInstallation, result agent.OPNsenseInstallResult, key ed25519.PrivateKey) (domain.SignedOPNsenseReadiness, error) {
	observed, err := json.Marshal(installed)
	if err != nil {
		return domain.SignedOPNsenseReadiness{}, err
	}
	digest := sha256.Sum256(observed)
	return domain.SignOPNsenseReadiness(domain.OPNsenseReadiness{SchemaVersion: domain.OPNsenseReadinessVersion,
		AuthorityID: authority, Permit: installed.Installation.Permit, ReceiptDigest: hex.EncodeToString(digest[:]),
		RulesDigest: result.RulesDigest, ManagementDigest: result.Management, ObservedAt: result.ObservedAt.Format(time.RFC3339Nano)}, key)
}

func scopedOPNsenseAssignment(assignment etcd.OPNsenseAssignment) (agent.OPNsenseAssignment, error) {
	plan := assignment.Artifact.Plan
	result := agent.OPNsenseAssignment{Policy: plan.Policy, Permit: assignment.Permit, UnconfirmedInitial: assignment.UnconfirmedInitial, DataDevices: make(map[string]bool)}
	for _, ingress := range plan.ManagedIngress {
		result.Ingress = append(result.Ingress, opnsense.IngressIdentity{Device: ingress.Device, Source: ingress.Source})
		result.DataDevices[ingress.Device] = true
	}
	if plan.Policy != nil {
		// Policy mode only attaches inbound PF rules on ManagedIngress; host-originated
		// management TLS to an upstream controller on a WAN egress interface stays
		// independently verified before and after PF reload by ObserveManagementPath.
		return result, nil
	}
	for _, route := range plan.Routes {
		if len(route.Candidates) == 0 {
			return agent.OPNsenseAssignment{}, etcd.ErrOPNsensePermit
		}
		result.Rules = append(result.Rules, route.Candidates[0].Evidence)
		for _, choice := range route.Candidates {
			rule := choice.Evidence.Rule
			result.DataDevices[rule.CurrentGateway.Device] = true
			result.DataDevices[rule.TargetGateway.Device] = true
		}
	}
	return result, nil
}
