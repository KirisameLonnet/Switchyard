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
