//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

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
		var lease openwrt.FW4ForwardLease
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
