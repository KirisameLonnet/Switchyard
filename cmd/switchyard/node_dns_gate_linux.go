//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net/netip"
	"os/signal"
	"syscall"

	"switchyard/internal/agent"
)

func runNodeDNSGate(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-dns-gate", flag.ContinueOnError)
	flags.SetOutput(out)
	var listen singleArgument
	flags.Var(&listen, "listen", "UDP/TCP endpoint from the installed DNS profile")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !listen.set {
		return errors.New("usage: switchyard node-openwrt-dns-gate --listen ADDRESS:PORT")
	}
	endpoint, err := netip.ParseAddrPort(listen.value)
	if err != nil || endpoint.Port() == 0 {
		return errors.New("invalid DNS gate listener")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	err = agent.ServeOpenWrtDNSGate(ctx, endpoint)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
