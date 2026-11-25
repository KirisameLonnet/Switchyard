//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/platform/linuxroute"
)

func runNodeRouteInspect(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-route-inspect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "config", "")
	if err := flags.Parse(args); err != nil || !file.set || flags.NArg() != 0 {
		return errors.New("usage: switchyard node-route-inspect --config FILE")
	}
	var lease linuxroute.Lease
	if readAuthorizeInput(file.value, &lease, 16<<10) != nil {
		return errors.New("invalid private node route configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	observation, err := linuxroute.Inspect(ctx, lease)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(observation)
}

func runNodeWireGuardInspect(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-wireguard-inspect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "config", "")
	if err := flags.Parse(args); err != nil || !file.set || flags.NArg() != 0 {
		return errors.New("usage: switchyard node-wireguard-inspect --config FILE")
	}
	var probe linuxroute.WireGuardProbe
	if readAuthorizeInput(file.value, &probe, 128<<10) != nil {
		return errors.New("invalid private WireGuard observation configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	observation, err := linuxroute.ObserveWireGuard(ctx, probe)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(observation)
}
