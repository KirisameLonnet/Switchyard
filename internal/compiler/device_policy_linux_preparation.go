package compiler

import (
	"encoding/json"
	"reflect"

	"switchyard/internal/domain"
)

func LinuxDevicePolicyTargetInputs(challenge domain.DevicePolicyTargetChallenge, raw []byte) (domain.CompilationInputs, error) {
	var empty domain.CompilationInputs
	capabilities := linuxDeviceSnapshot(domain.SnapshotCapabilities, "linux-device-template", raw)
	c, err := readLinuxDevicePolicyCapabilities(challenge.Scope.TenantID, capabilities)
	if !challenge.Valid() || err != nil || c.Model.Scope != challenge.Scope || c.ProgramDigest != "" || c.WithdrawalOf != "" ||
		c.Model.RoutePool != nil || !validRouteChain(c.Model.Prerouting) || !validRouteChain(c.Model.Forwarding) ||
		c.Model.Prerouting.Table == c.Model.Forwarding.Table && c.Model.Prerouting.Chain == c.Model.Forwarding.Chain {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	return blankDevicePolicyInputs(challenge, []compileIngress{}, c), nil
}

func linuxDeviceSnapshot(kind domain.SnapshotKind, version string, content []byte) domain.Snapshot {
	return domain.Snapshot{Kind: kind, Version: version, Digest: policyDigest(content), Content: content}
}

func selectLinuxDevicePreparation(baseline, template domain.CompilationInputs, withdraw bool) (LinuxDevicePolicyCapabilities, error) {
	old, err := readLinuxDevicePolicyCapabilities(baseline.TenantID, baseline.Capabilities)
	if err != nil {
		return LinuxDevicePolicyCapabilities{}, err
	}
	registered, err := readLinuxDevicePolicyCapabilities(template.TenantID, template.Capabilities)
	if err != nil || !sameLinuxDeviceTemplate(old, registered) {
		return LinuxDevicePolicyCapabilities{}, domain.ErrRoleBindingFacts
	}
	registered.Model.Prerouting.BaseDigest, registered.Model.Forwarding.BaseDigest = old.Model.Prerouting.BaseDigest, old.Model.Forwarding.BaseDigest
	registered.ProgramDigest, registered.WithdrawalOf = "", ""
	if withdraw {
		if old.ProgramDigest == "" || old.WithdrawalOf != "" {
			return LinuxDevicePolicyCapabilities{}, ErrDevicePolicyRemovalRequired
		}
		registered.WithdrawalOf = old.ProgramDigest
	}
	return registered, nil
}

func sameLinuxDeviceTemplate(a, b LinuxDevicePolicyCapabilities) bool {
	a.Model.Prerouting.BaseDigest, b.Model.Prerouting.BaseDigest = "", ""
	a.Model.Forwarding.BaseDigest, b.Model.Forwarding.BaseDigest = "", ""
	a.ProgramDigest, b.ProgramDigest = "", ""
	a.WithdrawalOf, b.WithdrawalOf = "", ""
	return reflect.DeepEqual(a, b)
}

// PlanLinuxDevicePreparation compiles the exact browser job with the
// native base measured by the node. The store recompiles the signed
// capability before admitting the result.
func PlanLinuxDevicePreparation(job domain.PolicyPreparationJob, pre, forward string) (LinuxDevicePolicyCapabilities, LinuxStagedPlan, error) {
	var empty LinuxDevicePolicyCapabilities
	var absent LinuxStagedPlan
	p, err := DecodeDevicePolicyPreparation(job)
	if err != nil || p.Linux == nil || !validPathDigest(pre) || !validPathDigest(forward) {
		return empty, absent, domain.ErrPolicyPreparation
	}
	next := *p.Linux
	next.Model.Prerouting.BaseDigest, next.Model.Forwarding.BaseDigest = pre, forward
	raw, _ := json.Marshal(next)
	snapshots := []domain.Snapshot{p.Intent, p.Inventory, linuxDeviceSnapshot(domain.SnapshotCapabilities, p.Intent.Version, raw), job.Baseline.Sources}
	manifest, byKind, analysis, err := freezeCompileInputs(job.Scope.TenantID, LinuxDevicePolicyReleaseCompiler, snapshots)
	if err != nil {
		return empty, absent, err
	}
	compiled, err := compileLinuxDevicePolicyRelease(job.Scope.TenantID, manifest, byKind, analysis.Resolved)
	if err != nil {
		return empty, absent, err
	}
	plan := compiled.Linux[0]
	next.ProgramDigest = LinuxRoutedProgramDigest(plan.Program)
	return next, plan, nil
}
