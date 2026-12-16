//go:build freebsd

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strconv"
	"time"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func runNodeOPNsensePolicy(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-opnsense-policy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var programFile, preparedFile, group, planHash, position singleArgument
	var register bool
	flags.Var(&programFile, "program", "")
	flags.Var(&preparedFile, "prepared", "")
	flags.BoolVar(&register, "register", false, "")
	flags.Var(&group, "select-group", "")
	flags.Var(&planHash, "plan-hash", "")
	flags.Var(&position, "position", "")
	usage := errors.New("usage: switchyard node-opnsense-policy (--program FILE [--register] | --prepared FILE | --select-group ID --plan-hash HASH --position N)")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return usage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if group.set || planHash.set || position.set {
		n, err := strconv.ParseUint(position.value, 10, 32)
		if err != nil || !group.set || !planHash.set || programFile.set || preparedFile.set || register {
			return usage
		}
		return agent.SwitchOPNsenseSelection(ctx, planHash.value, group.value, domain.SelectorPosition(n))
	}
	if programFile.set == preparedFile.set || register && preparedFile.set {
		return usage
	}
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
