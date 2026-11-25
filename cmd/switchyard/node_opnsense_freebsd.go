//go:build freebsd

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/platform/opnsense"
)

func runNodeOPNsenseInspect(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard node-opnsense-inspect --gateway NAME")
	flags := flag.NewFlagSet("node-opnsense-inspect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var gateway singleArgument
	flags.Var(&gateway, "gateway", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !gateway.set {
		return usage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	capabilities, err := opnsense.Observe(ctx, gateway.value)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(capabilities)
}
