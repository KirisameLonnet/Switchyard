//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const openWrtDNSOwnedMarker = "switchyard:dns-set:"

func openWrtPolicyMosDNS(dns *domain.OpenWrtDNSPolicy) (MosDNSBinding, []domain.DNSDomainGroup) {
	return MosDNSBinding{Scope: dns.Scope, ResponseSequence: dns.ResponseSequence, ClientNetworks: dns.ClientNetworks,
		FixedTimeout: time.Duration(dns.TimeoutSeconds) * time.Second}, dns.DomainGroups()
}

func openWrtPolicyDNSBindings(candidate PolicyCandidate) (MosDNSBinding, []domain.DNSDomainGroup, []domain.DNSDomainGroup) {
	var binding MosDNSBinding
	var original, next []domain.DNSDomainGroup
	if candidate.PreviousDNS != nil {
		binding, original = openWrtPolicyMosDNS(candidate.PreviousDNS)
	}
	if candidate.Program.DNS != nil {
		binding, next = openWrtPolicyMosDNS(candidate.Program.DNS)
	}
	return binding, original, next
}

func prepareOpenWrtPolicyDNS(ctx context.Context, candidate PolicyCandidate, previousDefinitions []byte) (*domain.OpenWrtDNSPreparation, error) {
	if bytes.Contains(previousDefinitions, []byte(openWrtDNSOwnedMarker)) != (candidate.PreviousDNS != nil) {
		return nil, ErrMosDNSBinding
	}
	if candidate.Program.DNS == nil && candidate.PreviousDNS == nil {
		return nil, nil
	}
	if usesDNSGate(candidate.Program.DNS, candidate.PreviousDNS) {
		return prepareDNSGate(ctx, candidate, previousDefinitions)
	}
	version, err := ReadMosDNSVersion(ctx)
	if err != nil {
		return nil, err
	}
	binding, previousGroups, groups := openWrtPolicyDNSBindings(candidate)
	before, original, err := readMosDNSRuntime(ctx, binding, version, previousGroups)
	if err != nil || !compiler.ValidOpenWrtDNSConfigName(before.ConfigFile) {
		return nil, errors.Join(ErrMosDNSBinding, err)
	}
	config, _, err := readMosDNSConfig(before.ConfigFile)
	if err != nil || observationDigest(config) != before.Config {
		return nil, errors.Join(ErrMosDNSBinding, err)
	}
	if candidate.PreviousDNS != nil {
		if !bytes.HasPrefix(previousDefinitions, original.NFTDefinitions()) {
			return nil, ErrMosDNSBinding
		}
		if _, err := ObserveMosDNSAddressSets(ctx, original, 1); err != nil {
			return nil, err
		}
	}
	next, err := PrepareMosDNSPlan(binding, version, config, groups)
	if err != nil {
		return nil, err
	}
	after, _, err := readMosDNSRuntime(ctx, binding, version, previousGroups)
	if err != nil || before != after {
		return nil, errors.Join(ErrMosDNSBinding, err)
	}
	return &domain.OpenWrtDNSPreparation{ConfigFilename: before.ConfigFile, ConfigDigest: before.Config,
		OriginalDigest: before.Fragment, CandidateDigest: observationDigest(next.fragment)}, nil
}

func activateOpenWrtPolicyDNS(ctx context.Context, p PolicyPreparation, authorize func() error) error {
	if p.DNS == nil {
		return nil
	}
	if usesDNSGate(p.Candidate.Program.DNS, p.Candidate.PreviousDNS) {
		return verifyDNSGateResolver(ctx, p)
	}
	binding, previousGroups, groups := openWrtPolicyDNSBindings(p.Candidate)
	config, version, before, candidate, err := openWrtPolicyDNSPlans(ctx, p)
	if err != nil {
		return err
	}
	running, _, err := readMosDNSRuntime(ctx, binding, version, previousGroups)
	if err != nil || running.ConfigFile != p.DNS.ConfigFilename || running.Config != p.DNS.ConfigDigest || running.Fragment != p.DNS.OriginalDigest {
		return errors.Join(ErrMosDNSBinding, err)
	}
	if p.DNS.OriginalDigest == p.DNS.CandidateDigest {
		return nil
	}
	if err := authorize(); err != nil {
		return err
	}
	if err := WriteMosDNSInclude(candidate, config, observationDigest(before.fragment)); err != nil {
		return err
	}
	return restartOpenWrtPolicyResolver(ctx, binding, version, groups, *p.DNS, p.DNS.CandidateDigest)
}

func restoreOpenWrtPolicyDNS(ctx context.Context, p PolicyPreparation) error {
	if p.DNS == nil {
		return nil
	}
	if usesDNSGate(p.Candidate.Program.DNS, p.Candidate.PreviousDNS) {
		return verifyDNSGateResolver(ctx, p)
	}
	config, version, before, candidate, err := openWrtPolicyDNSPlans(ctx, p)
	if err != nil {
		return err
	}
	dir, err := openMosDNSFragmentDirectory()
	if err != nil {
		return err
	}
	raw, _, err := readFW4Fragment(int(dir.Fd()), before.fragmentName)
	dir.Close()
	if err != nil {
		return err
	}
	binding, previousGroups, _ := openWrtPolicyDNSBindings(p.Candidate)
	switch {
	case bytes.Equal(raw, before.fragment):
		running, _, err := readMosDNSRuntime(ctx, binding, version, previousGroups)
		if err == nil && running.ConfigFile == p.DNS.ConfigFilename && running.Config == p.DNS.ConfigDigest && running.Fragment == p.DNS.OriginalDigest {
			return nil
		}
	case bytes.Equal(raw, candidate.fragment):
		if err := WriteMosDNSInclude(before, config, p.DNS.CandidateDigest); err != nil {
			return err
		}
	default:
		return ErrMosDNSBinding
	}
	return restartOpenWrtPolicyResolver(ctx, binding, version, previousGroups, *p.DNS, p.DNS.OriginalDigest)
}

func openWrtPolicyDNSPlans(ctx context.Context, p PolicyPreparation) ([]byte, string, MosDNSPlan, MosDNSPlan, error) {
	var empty MosDNSPlan
	if !compiler.ValidOpenWrtDNSPreparation(p) || p.DNS == nil {
		return nil, "", empty, empty, ErrMosDNSBinding
	}
	config, _, err := readMosDNSConfig(p.DNS.ConfigFilename)
	if err != nil || observationDigest(config) != p.DNS.ConfigDigest {
		return nil, "", empty, empty, errors.Join(ErrMosDNSBinding, err)
	}
	version, err := ReadMosDNSVersion(ctx)
	if err != nil {
		return nil, "", empty, empty, err
	}
	binding, previousGroups, groups := openWrtPolicyDNSBindings(p.Candidate)
	before, err := PrepareMosDNSPlan(binding, version, config, previousGroups)
	if err != nil || observationDigest(before.fragment) != p.DNS.OriginalDigest {
		return nil, "", empty, empty, errors.Join(ErrMosDNSBinding, err)
	}
	candidate, err := PrepareMosDNSPlan(binding, version, config, groups)
	if err != nil || observationDigest(candidate.fragment) != p.DNS.CandidateDigest {
		return nil, "", empty, empty, errors.Join(ErrMosDNSBinding, err)
	}
	return config, version, before, candidate, nil
}

func restartOpenWrtPolicyResolver(ctx context.Context, binding MosDNSBinding, version string, groups []domain.DNSDomainGroup,
	proof domain.OpenWrtDNSPreparation, fragment string,
) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// Process start times are exposed in 10 ms kernel ticks. Leave a gap
	// after the durable swap before restarting the already-provisioned service.
	settle := time.NewTimer(25 * time.Millisecond)
	defer settle.Stop()
	select {
	case <-ctx.Done():
		return errors.Join(ErrMosDNSBinding, ctx.Err())
	case <-settle.C:
	}
	cmd := exec.CommandContext(ctx, "/etc/init.d/mosdns", "restart")
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	cmd.Stdout, cmd.Stderr = &boundedObservation{}, &boundedObservation{}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return errors.Join(ErrMosDNSBinding, err)
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, _, err := readMosDNSRuntime(ctx, binding, version, groups)
		if err == nil && state.ConfigFile == proof.ConfigFilename && state.Config == proof.ConfigDigest && state.Fragment == fragment {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ErrMosDNSBinding, ctx.Err())
		case <-ticker.C:
		}
	}
}

// ObserveOpenWrtPolicyDNS reports only the exact live resolver, owned sets and
// staged config. The set observation does not change the installation digest.
func ObserveOpenWrtPolicyDNS(ctx context.Context, p PolicyPreparation) ([]domain.DNSAddressSet, error) {
	if !compiler.ValidOpenWrtDNSPreparation(p) {
		return nil, ErrMosDNSBinding
	}
	if p.DNS == nil {
		return nil, nil
	}
	if usesDNSGate(p.Candidate.Program.DNS, p.Candidate.PreviousDNS) {
		if err := verifyDNSGateResolver(ctx, p); err != nil {
			return nil, err
		}
		return ObserveMosDNSAddressSets(ctx, dnsGateSetPlan(p.Candidate.Program.DNS), 1)
	}
	version, err := ReadMosDNSVersion(ctx)
	if err != nil {
		return nil, err
	}
	binding, _, groups := openWrtPolicyDNSBindings(p.Candidate)
	before, plan, err := readMosDNSRuntime(ctx, binding, version, groups)
	if err != nil || before.ConfigFile != p.DNS.ConfigFilename || before.Config != p.DNS.ConfigDigest || before.Fragment != p.DNS.CandidateDigest {
		return nil, errors.Join(ErrMosDNSBinding, err)
	}
	sets, err := ObserveMosDNSAddressSets(ctx, plan, 1)
	if err != nil {
		return nil, err
	}
	after, _, err := readMosDNSRuntime(ctx, binding, version, groups)
	if err != nil || before != after {
		return nil, errors.Join(ErrMosDNSBinding, err)
	}
	return sets, nil
}
