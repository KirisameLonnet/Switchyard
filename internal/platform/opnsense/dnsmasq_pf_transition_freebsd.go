//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

type dnsmasqPFTransition struct {
	before     []byte
	after      []byte
	inspection DnsmasqPFPlan
	introduced DnsmasqPFPlan
}

func buildDnsmasqPFTransition(program domain.OPNsensePolicyProgram, previous *domain.OPNsenseDNSPolicy) (dnsmasqPFTransition, error) {
	profile := program.Model.DNSResolver
	if profile == nil || previous == nil && program.DNS == nil {
		return dnsmasqPFTransition{}, ErrDnsmasqPF
	}
	binding := DnsmasqPFBinding{Scope: profile.Scope, IngressDevice: profile.IngressDevice, IdleTimeout: time.Duration(profile.IdleTimeoutSeconds) * time.Second}
	compile := func(dns *domain.OPNsenseDNSPolicy) (DnsmasqPFPlan, error) {
		var groups []domain.DNSDomainGroup
		if dns != nil {
			groups = dns.Groups
		}
		return CompileDnsmasqPFPlan(binding, groups)
	}
	prior, err := compile(previous)
	if err != nil {
		return dnsmasqPFTransition{}, err
	}
	next, err := compile(program.DNS)
	if err != nil {
		return dnsmasqPFTransition{}, err
	}
	t := dnsmasqPFTransition{inspection: next}
	t.inspection.aliases = slices.Clone(prior.aliases)
	t.inspection.boundaries = append(slices.Clone(prior.boundaries), next.boundaries...)
	for _, alias := range next.aliases {
		if !slices.Contains(prior.aliases, alias) {
			t.inspection.aliases = append(t.inspection.aliases, alias)
			t.introduced.aliases = append(t.introduced.aliases, alias)
		}
	}
	if previous != nil {
		t.before = prior.fragment
	}
	if program.DNS != nil {
		t.after = next.fragment
	}
	return t, nil
}

func prepareDnsmasqPFTransition(ctx context.Context, program domain.OPNsensePolicyProgram, previous *domain.OPNsenseDNSPolicy) (DnsmasqPFPreparation, error) {
	t, err := buildDnsmasqPFTransition(program, previous)
	if err != nil {
		return DnsmasqPFPreparation{}, err
	}
	baseline, err := t.prepare(ctx)
	if err != nil {
		return DnsmasqPFPreparation{}, err
	}
	return baseline, validateDnsmasqPFFragment(ctx, t.inspection)
}

func (t dnsmasqPFTransition) prepare(ctx context.Context) (DnsmasqPFPreparation, error) {
	d, err := readDnsmasqPFDeclarations(ctx, t.inspection)
	if err != nil {
		return DnsmasqPFPreparation{}, err
	}
	return t.prepareDeclaration(ctx, d)
}

func (t dnsmasqPFTransition) prepareDeclaration(ctx context.Context, d dnsmasqPFDeclarations) (DnsmasqPFPreparation, error) {
	if !bytes.Equal(d.include, t.before) || len(t.introduced.aliases) > 0 && !dnsmasqPFAliasesDetached(t.introduced, d.tables, true) {
		return DnsmasqPFPreparation{}, fmt.Errorf("%w: resolver baseline or newly selected tables changed", ErrDnsmasqPF)
	}
	prior := t.inspection
	if t.before != nil {
		prior.fragment = t.before
	}
	p, err := d.readResolver(ctx, prior, t.before != nil)
	if err != nil {
		return DnsmasqPFPreparation{}, err
	}
	if t.after == nil {
		p.CandidateIncludeSHA256 = ""
	} else {
		p.CandidateIncludeSHA256 = dnsmasqPFDigest(t.after)
	}
	return p, nil
}

// With the PF ingress protection active, apply only the previously frozen
// resolver transition. Recovery uses the same two exact fragment versions.
func applyPolicyDNS(ctx context.Context, p domain.OPNsensePolicyPreparation, restore bool, authorize func() error) error {
	if p.DNS == nil {
		return nil
	}
	t, err := buildDnsmasqPFTransition(p.Program, p.DNS.Previous)
	if err != nil || !t.matches(p.DNS.Native) {
		return ErrDnsmasqPF
	}
	return withDnsmasqPFLock(func(directory *os.File) error {
		d, err := readDnsmasqPFDeclarations(ctx, t.inspection)
		if err != nil {
			return err
		}
		target := t.after
		if restore {
			target = t.before
		}
		if d.prepared.ExternalSHA256 != p.DNS.Native.ExternalSHA256 ||
			!bytes.Equal(d.include, t.before) && !(restore && bytes.Equal(d.include, t.after)) ||
			!dnsmasqPFAliasesDetached(t.inspection, d.tables, false) {
			return fmt.Errorf("%w: resolver declarations or table references changed", ErrDnsmasqPF)
		}
		if !restore {
			baseline, err := t.prepareDeclaration(ctx, d)
			if err != nil || baseline != p.DNS.Native {
				return fmt.Errorf("%w: resolver changed after preflight", ErrDnsmasqPF)
			}
		}
		if err := authorize(); err != nil {
			return err
		}
		plan := t.inspection
		if target != nil {
			plan.fragment = target
		}
		if bytes.Equal(d.include, target) {
			if target != nil {
				if _, err := d.readResolver(ctx, plan, true); err == nil {
					return nil
				}
			}
		} else if err := replacePolicyDNSInclude(directory, plan, d.include != nil, target); err != nil {
			return err
		}
		if err := restartAndVerifyDnsmasqPF(ctx, plan, p.DNS.Native, target != nil); err != nil {
			return err
		}
		return authorize()
	})
}

func ObservePolicyDNSAddressSets(ctx context.Context, p domain.OPNsensePolicyPreparation, sequence uint64) ([]domain.DNSAddressSet, error) {
	if p.DNS == nil || p.Program.DNS == nil {
		return nil, ErrDnsmasqPF
	}
	if _, err := ObservePolicy(ctx, p); err != nil {
		return nil, err
	}
	profile := p.Program.Model.DNSResolver
	binding := DnsmasqPFBinding{Scope: profile.Scope, IngressDevice: profile.IngressDevice, IdleTimeout: time.Duration(profile.IdleTimeoutSeconds) * time.Second}
	plan, err := CompileDnsmasqPFPlan(binding, p.Program.DNS.Groups)
	if err != nil {
		return nil, err
	}
	sets, err := ObserveDnsmasqPFAddressSets(ctx, plan, sequence)
	if err != nil {
		return nil, err
	}
	if err := observePolicyDNS(ctx, p); err != nil {
		return nil, err
	}
	return sets, nil
}

func (t dnsmasqPFTransition) matches(p DnsmasqPFPreparation) bool {
	digest := func(raw []byte) string {
		if raw == nil {
			return ""
		}
		return dnsmasqPFDigest(raw)
	}
	return p.CurrentIncludeSHA256 == digest(t.before) && p.CandidateIncludeSHA256 == digest(t.after)
}

func replacePolicyDNSInclude(directory *os.File, plan DnsmasqPFPlan, exists bool, content []byte) error {
	if !exists {
		return installDnsmasqPFInclude(directory, plan)
	}
	fd := int(directory.Fd())
	if content == nil {
		if err := unix.Unlinkat(fd, plan.file, 0); err != nil {
			return err
		}
		return directory.Sync()
	}
	temp, err := os.CreateTemp(directory.Name(), ".switchyard-dns-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(content)
	if err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	leaf := strings.TrimPrefix(temp.Name(), directory.Name()+"/")
	if err := unix.Renameat(fd, leaf, fd, plan.file); err != nil {
		return err
	}
	return directory.Sync()
}

func observePolicyDNS(ctx context.Context, p domain.OPNsensePolicyPreparation) error {
	if p.DNS == nil {
		return nil
	}
	t, err := buildDnsmasqPFTransition(p.Program, p.DNS.Previous)
	if err != nil || !t.matches(p.DNS.Native) {
		return ErrDnsmasqPF
	}
	d, err := readDnsmasqPFDeclarations(ctx, t.inspection)
	if err != nil {
		return err
	}
	if d.prepared.ExternalSHA256 != p.DNS.Native.ExternalSHA256 || !bytes.Equal(t.after, d.include) {
		return fmt.Errorf("%w: installed resolver changed", ErrDnsmasqPF)
	}
	_, err = d.readResolver(ctx, t.inspection, t.after != nil)
	return err
}
