//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"reflect"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func runNodeOpenWrtInspect(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-inspect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var leaseFile singleArgument
	flags.Var(&leaseFile, "fw4-lease", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("usage: switchyard node-openwrt-inspect [--fw4-lease FILE]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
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
	result, err := openwrt.Observe(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func runNodeOpenWrtPrepare(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-prepare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var planFile, configFile singleArgument
	flags.Var(&planFile, "plan", "")
	flags.Var(&configFile, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || planFile.set == configFile.set {
		return errors.New("usage: switchyard node-openwrt-prepare (--plan FILE | --config FILE)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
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
