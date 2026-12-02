package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func runCompileOpenWrtPolicy(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("compile-openwrt-policy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tenant, modelFile, intentFile singleArgument
	flags.Var(&tenant, "tenant", "")
	flags.Var(&modelFile, "model", "")
	flags.Var(&intentFile, "intent", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !tenant.set || !modelFile.set || !intentFile.set {
		return errors.New("usage: switchyard compile-openwrt-policy --tenant TENANT --model FILE --intent FILE")
	}
	var model compiler.OpenWrtPolicyModel
	if readAuthorizeInput(modelFile.value, &model, 1<<20) != nil {
		return errors.New("invalid native OpenWrt policy model")
	}
	input, err := loadIntentSnapshot("openwrt-policy-draft", intentFile.value)
	if err != nil {
		return err
	}
	analysis, err := compiler.AnalyzePolicyDraftSnapshot(tenant.value, input)
	if err != nil {
		return err
	}
	if err := compiler.ValidateOpenWrtDNSIntent(analysis, model); err != nil {
		return err
	}
	program, err := compiler.CompileOpenWrtPolicyProgram(tenant.value, analysis.Resolved.Policy, model)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		SchemaVersion string                      `json:"schemaVersion"`
		Installable   bool                        `json:"installable"`
		Program       domain.OpenWrtPolicyProgram `json:"program"`
	}{"switchyard.openwrt-policy-draft.v2", false, program})
}

// Produces the canonical typed capability encoding accepted by publication.
func runFreezeOpenWrtPolicyCapabilities(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("freeze-openwrt-policy-capabilities", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var modelFile, preparedFile singleArgument
	flags.Var(&modelFile, "model", "")
	flags.Var(&preparedFile, "prepared", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !modelFile.set || !preparedFile.set {
		return errors.New("usage: switchyard freeze-openwrt-policy-capabilities --model FILE --prepared FILE")
	}
	var c compiler.OpenWrtPolicyCapabilities
	c.SchemaVersion = compiler.OpenWrtPolicyCapabilitiesSchema
	if readAuthorizeInput(modelFile.value, &c.Model, 1<<20) != nil || readAuthorizeInput(preparedFile.value, &c.Preparation, 1<<20) != nil || !compiler.ValidOpenWrtPolicyPreparation(c.Preparation) {
		return errors.New("invalid prepared OpenWrt policy capability")
	}
	return json.NewEncoder(out).Encode(c)
}
