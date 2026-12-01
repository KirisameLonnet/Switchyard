package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func runCompileOPNsensePolicy(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("compile-opnsense-policy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tenant, modelFile, intentFile singleArgument
	flags.Var(&tenant, "tenant", "")
	flags.Var(&modelFile, "model", "")
	flags.Var(&intentFile, "intent", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !tenant.set || !modelFile.set || !intentFile.set {
		return errors.New("usage: switchyard compile-opnsense-policy --tenant TENANT --model FILE --intent FILE")
	}
	var model domain.OPNsensePolicyModel
	if readAuthorizeInput(modelFile.value, &model, 1<<20) != nil {
		return errors.New("invalid OPNsense policy model")
	}
	analysis, err := loadIntent(tenant.value, "opnsense-policy-draft", intentFile.value)
	if err != nil {
		return err
	}
	program, err := compiler.CompileOPNsensePolicyProgram(tenant.value, analysis.Resolved.Policy, model)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		SchemaVersion string                       `json:"schemaVersion"`
		Installable   bool                         `json:"installable"`
		Program       domain.OPNsensePolicyProgram `json:"program"`
	}{"switchyard.opnsense-policy-draft.v2", false, program})
}
func runFreezeOPNsensePolicyCapabilities(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("freeze-opnsense-policy-capabilities", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "prepared", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !file.set {
		return errors.New("usage: switchyard freeze-opnsense-policy-capabilities --prepared FILE")
	}
	var p domain.OPNsensePolicyPreparation
	if readAuthorizeInput(file.value, &p, 4<<20) != nil || !compiler.ValidOPNsensePolicyPreparation(p) {
		return errors.New("invalid prepared OPNsense policy")
	}
	return json.NewEncoder(out).Encode(compiler.OPNsensePolicyCapabilities{SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema, Preparation: p})
}
