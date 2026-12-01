//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"reflect"
	"syscall"
	"time"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func runNodeOpenWrtInspect(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-inspect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var leaseFile, routedLeaseFile, routedProgramFile, policyProgramFile, policyAnchorFile singleArgument
	var inventory bool
	flags.Var(&leaseFile, "fw4-lease", "")
	flags.Var(&routedLeaseFile, "routed-lease", "")
	flags.Var(&routedProgramFile, "routed-program", "")
	flags.Var(&policyProgramFile, "policy-program", "")
	flags.Var(&policyAnchorFile, "policy-anchor", "")
	flags.BoolVar(&inventory, "inventory", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || (leaseFile.set && inventory) || (routedLeaseFile.set && (leaseFile.set || inventory)) ||
		(routedProgramFile.set && (routedLeaseFile.set || leaseFile.set || inventory)) || (policyProgramFile.set && (leaseFile.set || routedLeaseFile.set || routedProgramFile.set || inventory)) || (policyAnchorFile.set && (leaseFile.set || routedLeaseFile.set || routedProgramFile.set || policyProgramFile.set || inventory)) {
		return errors.New("usage: switchyard node-openwrt-inspect [--inventory | --fw4-lease FILE | --routed-lease FILE | --routed-program FILE]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if policyAnchorFile.set {
		var lease domain.OpenWrtForwardLease
		if readAuthorizeInput(policyAnchorFile.value, &lease, 8<<10) != nil {
			return openwrt.ErrFW4Lease
		}
		result, err := openwrt.ObservePolicyAnchor(ctx, lease)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	if policyProgramFile.set {
		var program domain.OpenWrtPolicyProgram
		if readAuthorizeInput(policyProgramFile.value, &program, 1<<20) != nil {
			return openwrt.ErrFW4RoutedPlan
		}
		result, err := openwrt.ObserveInstalledPolicy(ctx, program)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	if inventory {
		namespace, err := os.Stat("/proc/self/ns/net")
		if err != nil {
			return err
		}
		stat, ok := namespace.Sys().(*syscall.Stat_t)
		if !ok {
			return agent.ErrInventoryReporter
		}
		collector := agent.OpenWrtInventoryCollector{Linux: agent.LinuxInventoryCollector{NamespaceDevice: uint64(stat.Dev), NamespaceInode: stat.Ino}}
		census, err := collector.Collect(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(struct {
			SchemaVersion string                        `json:"schemaVersion"`
			Collector     agent.LinuxInventoryCollector `json:"collector"`
			Census        agent.NativeInventoryCensus   `json:"census"`
		}{"switchyard.openwrt-inventory-census.v1", collector.Linux, census})
	}
	if leaseFile.set {
		var lease domain.OpenWrtForwardLease
		if readAuthorizeInput(leaseFile.value, &lease, 8<<10) != nil {
			return openwrt.ErrFW4Lease
		}
		result, err := openwrt.ObserveFW4ForwardLease(ctx, lease)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	if routedLeaseFile.set {
		var lease openwrt.RoutedLease
		if readAuthorizeInput(routedLeaseFile.value, &lease, 32<<10) != nil {
			return openwrt.ErrRoutedLease
		}
		result, err := openwrt.ObserveRoutedLease(ctx, lease)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	if routedProgramFile.set {
		var program domain.OpenWrtRoutedProgram
		if readAuthorizeInput(routedProgramFile.value, &program, 256<<10) != nil {
			return openwrt.ErrFW4RoutedPlan
		}
		result, err := openwrt.ObserveInstalledFW4Routed(ctx, program)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	result, err := openwrt.Observe(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func runNodeOpenWrtPrepare(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-prepare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var planFile, configFile, routedPlanFile, policyFile singleArgument
	flags.Var(&planFile, "plan", "")
	flags.Var(&configFile, "config", "")
	flags.Var(&routedPlanFile, "routed-plan", "")
	flags.Var(&policyFile, "policy", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("invalid OpenWrt preparation arguments")
	}
	selected := 0
	for _, value := range []singleArgument{planFile, configFile, routedPlanFile, policyFile} {
		if value.set {
			selected++
		}
	}
	if selected != 1 {
		return errors.New("usage: switchyard node-openwrt-prepare (--plan FILE | --config FILE | --routed-plan FILE | --policy FILE)")
	}
	budget := 25 * time.Second
	if policyFile.set {
		budget = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if policyFile.set {
		var candidate openwrt.PolicyCandidate
		if readAuthorizeInput(policyFile.value, &candidate, 2<<20) != nil {
			return openwrt.ErrFW4RoutedPlan
		}
		result, err := openwrt.PreparePolicy(ctx, candidate)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	if routedPlanFile.set {
		var candidate openwrt.FW4RoutedCandidate
		if readAuthorizeInput(routedPlanFile.value, &candidate, 256<<10) != nil {
			return openwrt.ErrFW4RoutedPlan
		}
		result, err := openwrt.PrepareFW4Routed(ctx, candidate)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	var plan domain.OpenWrtForwardBlockPlan
	var original nodeOpenWrtAssignment
	var read func(context.Context) (nodeOpenWrtAssignment, error)
	if configFile.set {
		get, closeAuthority, err := openNodeOpenWrtAssignment(ctx, configFile.value)
		if err != nil {
			return err
		}
		defer closeAuthority()
		read = get.read
		original, err = read(ctx)
		if err != nil {
			return err
		}
		plan = original.Artifact.Plan.Program
	} else if readAuthorizeInput(planFile.value, &plan, 256<<10) != nil {
		return openwrt.ErrFW4BlockPlan
	}
	result, err := openwrt.PrepareFW4ForwardBlock(ctx, plan)
	if err != nil {
		return err
	}
	if read != nil {
		current, err := read(ctx)
		if err != nil || !reflect.DeepEqual(current, original) {
			return errors.Join(openwrt.ErrFW4BlockPlan, err)
		}
	}
	return json.NewEncoder(out).Encode(result)
}
