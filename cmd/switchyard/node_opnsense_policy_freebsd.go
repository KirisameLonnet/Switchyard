//go:build freebsd

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
	"time"
)

func runNodeOPNsensePolicy(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-opnsense-policy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var programFile, preparedFile singleArgument
	var register bool
	flags.Var(&programFile, "program", "")
	flags.Var(&preparedFile, "prepared", "")
	flags.BoolVar(&register, "register", false, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || programFile.set == preparedFile.set || register && preparedFile.set {
		return errors.New("usage: switchyard node-opnsense-policy (--program FILE [--register] | --prepared FILE)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if preparedFile.set {
		var p domain.OPNsensePolicyPreparation
		if readAuthorizeInput(preparedFile.value, &p, 4<<20) != nil {
			return opnsense.ErrPolicy
		}
		digest, err := opnsense.ObservePolicy(ctx, p)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"activeRulesSha256": digest})
	}
	var program domain.OPNsensePolicyProgram
	if readAuthorizeInput(programFile.value, &program, 4<<20) != nil {
		return opnsense.ErrPolicy
	}
	if register {
		return opnsense.RegisterPolicyLease(ctx, program)
	}
	p, err := opnsense.PreparePolicy(ctx, program)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(p)
}
