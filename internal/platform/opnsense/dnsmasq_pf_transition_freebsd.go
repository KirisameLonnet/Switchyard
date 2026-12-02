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

func prepareDnsmasqPFTransition(ctx context.Context, program domain.OPNsensePolicyProgram, previous *domain.OPNsenseDNSPolicy) (*domain.OPNsenseDNSChange, error) {
	t, err := buildDnsmasqPFTransition(program, previous)
	if err != nil {
		return nil, err
	}
	change, err := t.prepare(ctx)
	if err != nil {
		return nil, err
	}
	change.Previous = previous
	return change, validateDnsmasqPFFragment(ctx, t.inspection)
}

func (t dnsmasqPFTransition) prepare(ctx context.Context) (*domain.OPNsenseDNSChange, error) {
	allowMissing := make([]string, 0, len(t.introduced.aliases))
	for _, alias := range t.introduced.aliases {
		allowMissing = append(allowMissing, alias.Name)
	}
	d, err := readDnsmasqPFDeclarationsWithAliases(ctx, t.inspection, dnsmasqPFAliasRead{allowMissing: allowMissing})
	if err != nil {
		return nil, err
	}
	baseline, err := t.prepareDeclaration(ctx, d)
	if err != nil {
		return nil, err
	}
	return &domain.OPNsenseDNSChange{Native: baseline, Provision: d.missing}, nil
}

func (t dnsmasqPFTransition) prepareDeclaration(ctx context.Context, d dnsmasqPFDeclarations) (DnsmasqPFPreparation, error) {
	if !bytes.Equal(d.include, t.before) || !d.aliasesDetached(t.introduced, true) {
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
		mode := dnsmasqPFAliasRead{exclude: p.DNS.Provision}
		if restore {
			mode.allowMissing = p.DNS.Provision
		}
		d, err := t.readProtectedDNS(ctx, p.DNS.Native, mode, restore)
		if err != nil {
			return err
		}
		target := t.after
		if restore {
			target = t.before
		}
		if !d.aliasesDetached(t.inspection, false) && (restore || p.DNS.Previous != nil) {
			if err := waitForPolicyDNSDetach(ctx, t.inspection, d.missing); err != nil {
				return err
			}
			d, err = t.readProtectedDNS(ctx, p.DNS.Native, mode, restore)
			if err != nil {
				return err
			}
		}
		if !d.aliasesDetached(t.inspection, false) {
			return fmt.Errorf("%w: protected PF tables are still referenced", ErrDnsmasqPF)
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
		finish := func() error {
			if !restore {
				return authorize()
			}
			return t.retireProvisionedTables(ctx, p.DNS.Provision, d.missing)
		}
		plan := t.inspection
		if target != nil {
			plan.fragment = target
		}
		if bytes.Equal(d.include, target) {
			if target != nil {
				if _, err := d.readResolver(ctx, plan, true); err == nil {
					return finish()
				}
			} else if current, err := d.readResolver(ctx, plan, false); err == nil &&
				current.BaselineSHA256 == p.DNS.Native.BaselineSHA256 {
				// The initial resolver is still running without an
				// include. Leave its baseline usable for a retry.
				return finish()
			}
		} else if err := replacePolicyDNSInclude(directory, plan, d.include != nil, target); err != nil {
			return err
		}
		if err := restartAndVerifyDnsmasqPFWithAliases(ctx, plan, p.DNS.Native, target != nil, mode); err != nil {
			return err
		}
		return finish()
	})
}

func (t dnsmasqPFTransition) readProtectedDNS(ctx context.Context, expected DnsmasqPFPreparation, mode dnsmasqPFAliasRead, restore bool) (dnsmasqPFDeclarations, error) {
	d, err := readDnsmasqPFDeclarationsWithAliases(ctx, t.inspection, mode)
	if err != nil {
		return dnsmasqPFDeclarations{}, err
	}
	if d.prepared.ExternalSHA256 != expected.ExternalSHA256 ||
		!bytes.Equal(d.include, t.before) && !(restore && bytes.Equal(d.include, t.after)) {
		return dnsmasqPFDeclarations{}, fmt.Errorf("%w: resolver declarations changed", ErrDnsmasqPF)
	}
	return d, nil
}

func waitForPolicyDNSDetach(ctx context.Context, plan DnsmasqPFPlan, missing []string) error {
	// FreeBSD releases unlinked rules during its periodic PF purge. A
	// successful guarded reload and state removal can precede that release.
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		tables, err := query(wait, "/sbin/pfctl", "-vvsT")
		if err != nil {
			return fmt.Errorf("%w: read protected PF tables: %w", ErrDnsmasqPF, err)
		}
		if (dnsmasqPFDeclarations{tables: tables, missing: missing}).aliasesDetached(plan, false) {
			return nil
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("%w: protected PF tables are still referenced: %w", ErrDnsmasqPF, wait.Err())
		case <-ticker.C:
		}
	}
}

func (t dnsmasqPFTransition) retireProvisionedTables(ctx context.Context, provision, missing []string) error {
	var owned DnsmasqPFPlan
	for _, alias := range t.introduced.aliases {
		if slices.Contains(provision, alias.Name) && !slices.Contains(missing, alias.Name) {
			owned.aliases = append(owned.aliases, alias)
		}
	}
	if len(owned.aliases) == 0 {
		return nil
	}
	tables, err := query(ctx, "/sbin/pfctl", "-vvsT")
	if err != nil || !dnsmasqPFAliasesDetached(owned, tables, false) {
		return fmt.Errorf("%w: a provisioned table is still referenced", ErrDnsmasqPF)
	}
	// OPNsense leaves persistent tables in the kernel after a ruleset
	// reload. Retire only this batch's detached tables before deleting
	// their declarations. A crash before that save can reload them.
	for _, alias := range owned.aliases {
		if _, err := query(ctx, "/sbin/pfctl", "-t", alias.Name, "-T", "kill"); err != nil {
			return fmt.Errorf("%w: retire detached table %s: %v", ErrDnsmasqPF, alias.Name, err)
		}
	}
	return nil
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
	d, err := readDnsmasqPFDeclarationsWithAliases(ctx, t.inspection, dnsmasqPFAliasRead{exclude: p.DNS.Provision})
	if err != nil {
		return err
	}
	if d.prepared.ExternalSHA256 != p.DNS.Native.ExternalSHA256 || !bytes.Equal(t.after, d.include) {
		return fmt.Errorf("%w: installed resolver changed", ErrDnsmasqPF)
	}
	_, err = d.readResolver(ctx, t.inspection, t.after != nil)
	return err
}
