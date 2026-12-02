//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// PrepareDnsmasqPFPolicy checks the native model and matching resolver
// together. It returns no executable preparation or installation permit.
func PrepareDnsmasqPFPolicy(ctx context.Context, analysis domain.IntentAnalysis, model domain.OPNsensePolicyModel, plan DnsmasqPFPlan) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	program, err := compiler.CompileOPNsenseDNSPolicyProgram(analysis, model, plan.binding.Scope, plan.binding.IngressDevice)
	if err != nil {
		return empty, err
	}
	aliases := make(map[domain.DNSGroupVersion]bool, len(plan.aliases))
	for _, alias := range plan.aliases {
		aliases[alias.Group] = true
	}
	for _, condition := range analysis.DNSConditions {
		if !aliases[condition.Groups[0]] {
			return empty, ErrDnsmasqPF
		}
	}
	resolver, err := PrepareDnsmasqPFPlan(ctx, plan)
	if err != nil {
		return empty, err
	}
	before, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: program})
	if err != nil {
		return empty, err
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		return empty, err
	}
	original, err := readGeneratedRules()
	if err != nil {
		return empty, err
	}
	rows := compiler.OPNsensePolicyRows(program)
	// An unrelated rule can otherwise assign a tag before the scoped
	// classifier or use the tag to affect later processing.
	for _, row := range rows {
		tag := row["tag"]
		if tag != "" && (strings.Contains(active.expanded, tag) || bytes.Contains(original, []byte(tag))) {
			return empty, fmt.Errorf("%w: reserved DNS rule tag is already in use", ErrPolicy)
		}
	}
	if _, err := expectedPolicyRules(ctx, program); err != nil {
		return empty, err
	}
	candidate := append(original, compiler.RenderOPNsensePolicy(program)...)
	if _, err := queryInput(ctx, bytes.NewReader(candidate), "/sbin/pfctl", "-nf", "-"); err != nil {
		return empty, errors.Join(ErrPolicy, err)
	}
	paths, err := observePolicyPaths(ctx, program)
	if err != nil {
		return empty, err
	}
	prepared, err := policyModel(ctx, nil, policyModelRequest{Operation: "prepare", Program: program,
		Rows: rows, ExternalDigest: before.ExternalDigest, Allowed: []string{before.GroupDigest}})
	if err != nil || prepared.Status != "prepared" {
		return empty, errors.Join(ErrPolicy, err)
	}
	after, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: program})
	if err != nil || !reflect.DeepEqual(before, after) {
		return empty, errors.Join(ErrPolicy, err)
	}
	latest, err := observeActiveRuleSet(ctx)
	if err != nil || latest != active {
		return empty, errors.Join(ErrPolicy, err)
	}
	recheckedPaths, err := observePolicyPaths(ctx, program)
	if err != nil || recheckedPaths != paths {
		return empty, errors.Join(ErrPolicy, err)
	}
	recheckedResolver, err := readDnsmasqPFNative(ctx, plan, false)
	if err != nil || recheckedResolver != resolver {
		return empty, errors.Join(ErrDnsmasqPF, err)
	}
	return program, nil
}
