//go:build freebsd

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"reflect"
	"syscall"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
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
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	authority, intent, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	read := func(ctx context.Context) (agent.OPNsenseAssignment, error) {
		assignment, err := authority.ReadOPNsensePlan(ctx, intent, config.Authority.Intent.Root, config.Request)
		if err != nil {
			return agent.OPNsenseAssignment{}, err
		}
		return scopedOPNsenseAssignment(assignment)
	}
	result, err := agent.ApplyOPNsenseGateway(ctx, management, read)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func runNodeOPNsenseWatch(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: switchyard node-opnsense-watch")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return agent.WatchOPNsenseGateway(ctx, func(message string) { fmt.Fprintln(out, message) })
}

func scopedOPNsenseAssignment(assignment etcd.OPNsenseAssignment) (agent.OPNsenseAssignment, error) {
	plan := assignment.Artifact.Plan
	result := agent.OPNsenseAssignment{Permit: assignment.Permit, DataDevices: make(map[string]bool)}
	for _, ingress := range plan.ManagedIngress {
		result.Ingress = append(result.Ingress, opnsense.IngressIdentity{Device: ingress.Device, Source: ingress.Source})
		result.DataDevices[ingress.Device] = true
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
