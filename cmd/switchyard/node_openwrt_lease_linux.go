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

func runNodeOpenWrtLeasePrepare(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-lease-prepare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var request, check, registration singleArgument
	flags.Var(&request, "request", "")
	flags.Var(&check, "check-prepared", "")
	flags.Var(&registration, "registered", "")
	usage := errors.New("usage: switchyard node-openwrt-lease-prepare (--request FILE | --check-prepared FILE | --registered FILE)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return usage
	}
	selected := 0
	for _, option := range []singleArgument{request, check, registration} {
		if option.set {
			selected++
		}
	}
	if selected != 1 {
		return usage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if request.set {
		var input openwrt.FW4RegistrationRequest
		if readAuthorizeInput(request.value, &input, 8<<10) != nil {
			return openwrt.ErrFW4Registration
		}
		result, err := openwrt.PrepareFW4Registration(ctx, input)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	var prepared openwrt.FW4Registration
	if check.set {
		if readAuthorizeInput(check.value, &prepared, 16<<10) != nil {
			return openwrt.ErrFW4Registration
		}
		if err := openwrt.RecheckFW4Registration(ctx, prepared); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(prepared)
	}
	if readAuthorizeInput(registration.value, &prepared, 16<<10) != nil {
		return openwrt.ErrFW4Registration
	}
	capability, err := openwrt.ObserveFW4Registration(ctx, prepared)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(capability)
}
