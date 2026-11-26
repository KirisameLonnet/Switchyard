//go:build linux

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
	"syscall"
	"time"

	"switchyard/internal/agent"
	"switchyard/internal/platform/openwrt"
)

func runNodeOpenWrtApply(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, managementFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&managementFile, "management", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !managementFile.set {
		return errors.New("usage: switchyard node-openwrt-apply --config FILE --management FILE")
	}
	if os.Geteuid() != 0 {
		return agent.ErrOpenWrtOperation
	}
	var management openwrt.ManagementPath
	if readAuthorizeInput(managementFile.value, &management, 128<<10) != nil {
		return openwrt.ErrManagementPath
	}
	process, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(process, time.Minute)
	defer cancel()
	read, closeAuthority, err := openNodeOpenWrtAssignment(ctx, configFile.value)
	if err != nil {
		return err
	}
	defer closeAuthority()
	result, err := agent.ApplyOpenWrtBlock(ctx, management, func(ctx context.Context) (agent.OpenWrtBlockAssignment, error) {
		row, err := read(ctx)
		return agent.OpenWrtBlockAssignment{Permit: row.Permit, Plan: row.Artifact.Plan.Program}, err
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func runNodeOpenWrtWatch(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: switchyard node-openwrt-watch")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return agent.WatchOpenWrtFW4(ctx, func(event string) { fmt.Fprintln(out, event) })
}
