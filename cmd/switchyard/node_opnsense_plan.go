package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
)

type nodeOPNsensePlanConfig struct {
	Authority blockAuthorityConfig     `json:"authority"`
	Request   etcd.OPNsensePlanRequest `json:"request"`
}

type nodeOPNsensePrepareOptions struct {
	managementFile singleArgument
	signingKey     singleArgument
	verifyIngress  bool
}

func runNodeOPNsensePlan(args []string, out io.Writer) error {
	config, err := readNodeOPNsensePlanConfig("node-opnsense-plan", args, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	authority, intent, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	result, err := authority.ReadOPNsensePlan(ctx, intent, config.Authority.Intent.Root, config.Request)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func readNodeOPNsensePlanConfig(command string, args []string, options *nodeOPNsensePrepareOptions) (nodeOPNsensePlanConfig, error) {
	var config nodeOPNsensePlanConfig
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "config", "")
	usage := "usage: switchyard " + command + " --config FILE"
	if options != nil {
		flags.Var(&options.managementFile, "management", "")
		if command == "node-opnsense-prepare" {
			flags.BoolVar(&options.verifyIngress, "verify-ingress-rules", false, "")
			usage += " [--management FILE] [--verify-ingress-rules]"
		} else if command == "node-opnsense-apply" {
			flags.Var(&options.signingKey, "sign-key", "")
			usage += " --management FILE [--sign-key FILE]"
		} else {
			usage += " --management FILE"
		}
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !file.set ||
		(command == "node-opnsense-apply" || command == "node-opnsense-observe") && (options == nil || !options.managementFile.set) {
		return config, errors.New(usage)
	}
	if readAuthorizeInput(file.value, &config, 256<<10) != nil || config.Authority.Intent.Root == "" {
		return config, errors.New("invalid private OPNsense plan configuration")
	}
	return config, nil
}
