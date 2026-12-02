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
		FixedTimeout: time.Duration(dns.TimeoutSeconds) * time.Second}, []domain.DNSDomainGroup{dns.Group}
}

func prepareOpenWrtPolicyDNS(ctx context.Context, dns *domain.OpenWrtDNSPolicy, previousDefinitions []byte) (*domain.OpenWrtDNSPreparation, error) {
	// The first profile starts at the provisioned, empty resolver hook.
	// Refuse to replace or remove an existing generation through this path.
	if bytes.Contains(previousDefinitions, []byte(openWrtDNSOwnedMarker)) {
		return nil, ErrMosDNSBinding
	}
	if dns == nil {
		return nil, nil
	}
	version, err := ReadMosDNSVersion(ctx)
	if err != nil {
		return nil, err
	}
	binding, groups := openWrtPolicyMosDNS(dns)
	before, _, err := readMosDNSRuntime(ctx, binding, version, nil)
	if err != nil || !compiler.ValidOpenWrtDNSConfigName(before.ConfigFile) {
		return nil, errors.Join(ErrMosDNSBinding, err)
	}
	config, _, err := readMosDNSConfig(before.ConfigFile)
	if err != nil || observationDigest(config) != before.Config {
		return nil, errors.Join(ErrMosDNSBinding, err)
	}
	next, err := PrepareMosDNSPlan(binding, version, config, groups)
	if err != nil {
		return nil, err
	}
	after, _, err := readMosDNSRuntime(ctx, binding, version, nil)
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
	binding, groups := openWrtPolicyMosDNS(p.Candidate.Program.DNS)
	config, version, before, candidate, err := openWrtPolicyDNSPlans(ctx, p)
	if err != nil {
		return err
	}
	running, _, err := readMosDNSRuntime(ctx, binding, version, nil)
	if err != nil || running.ConfigFile != p.DNS.ConfigFilename || running.Config != p.DNS.ConfigDigest || running.Fragment != p.DNS.OriginalDigest {
		return errors.Join(ErrMosDNSBinding, err)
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
	binding, _ := openWrtPolicyMosDNS(p.Candidate.Program.DNS)
	switch {
	case bytes.Equal(raw, before.fragment):
		running, _, err := readMosDNSRuntime(ctx, binding, version, nil)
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
	return restartOpenWrtPolicyResolver(ctx, binding, version, nil, *p.DNS, p.DNS.OriginalDigest)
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
	binding, groups := openWrtPolicyMosDNS(p.Candidate.Program.DNS)
	before, err := PrepareMosDNSPlan(binding, version, config, nil)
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
	version, err := ReadMosDNSVersion(ctx)
	if err != nil {
		return nil, err
	}
	binding, groups := openWrtPolicyMosDNS(p.Candidate.Program.DNS)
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
