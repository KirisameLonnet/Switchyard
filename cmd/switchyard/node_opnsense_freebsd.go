//go:build freebsd

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"reflect"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func runNodeOPNsenseInspect(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard node-opnsense-inspect --gateway NAME [--rule UUID --lease ID]")
	flags := flag.NewFlagSet("node-opnsense-inspect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var gateway, rule, lease singleArgument
	flags.Var(&gateway, "gateway", "")
	flags.Var(&rule, "rule", "")
	flags.Var(&lease, "lease", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !gateway.set || rule.set != lease.set {
		return usage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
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
	plan := assignment.Artifact.Plan
	routes := plan.Routes
	proofs := make([]domain.OPNsenseRuleEvidence, 0, len(routes))
	dataDevices := make(map[string]bool)
	for _, ingress := range plan.ManagedIngress {
		dataDevices[ingress.Device] = true
	}
	for _, route := range routes {
		if len(route.Candidates) == 0 {
			return etcd.ErrOPNsensePermit
		}
		proofs = append(proofs, route.Candidates[0].Evidence)
		for _, choice := range route.Candidates {
			rule := choice.Evidence.Rule
			dataDevices[rule.CurrentGateway.Device] = true
			dataDevices[rule.TargetGateway.Device] = true
		}
	}
	var managementDigest string
	if options.managementFile.set {
		managementDigest, err = opnsense.ObserveManagementPath(ctx, management, dataDevices)
		if err != nil {
			return err
		}
	}
	prepared, err := opnsense.PrepareGatewayBatch(ctx, proofs)
	if err != nil {
		return err
	}
	if options.verifyIngress {
		identities := make([]opnsense.IngressIdentity, 0, len(plan.ManagedIngress))
		for _, ingress := range plan.ManagedIngress {
			identities = append(identities, opnsense.IngressIdentity{Device: ingress.Device, Source: ingress.Source})
		}
		if err := opnsense.VerifyIngressBoundary(ctx, identities, proofs); err != nil {
			return err
		}
	}
	if options.managementFile.set {
		after, err := opnsense.ObserveManagementPath(ctx, management, dataDevices)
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
