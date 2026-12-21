//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func usesDNSGate(next, previous *domain.OpenWrtDNSPolicy) bool {
	return next != nil && next.Gate != nil || previous != nil && previous.Gate != nil
}

func dnsGateDigest(dns *domain.OpenWrtDNSPolicy) string {
	raw, _ := json.Marshal(dns)
	return observationDigest(raw)
}

func dnsGateSetPlan(dns *domain.OpenWrtDNSPolicy) MosDNSPlan {
	p := MosDNSPlan{fragment: []byte("switchyard-go-dns-gate")}
	if dns == nil {
		return p
	}
	p.fixedTimeout = time.Duration(dns.TimeoutSeconds) * time.Second
	for _, group := range dns.DomainGroups() {
		for _, family := range []domain.PathAddressFamily{domain.PathIPv4, domain.PathIPv6} {
			key := domain.DNSAddressSetKey{Resolver: dns.Scope, Group: group.Version, Family: family}
			name, _ := compiler.OpenWrtDNSSetIdentity(key)
			p.sets = append(p.sets, MosDNSSet{Key: key, Name: name})
		}
	}
	return p
}

func prepareDNSGate(ctx context.Context, c PolicyCandidate, definitions []byte) (*domain.OpenWrtDNSPreparation, error) {
	// Changing resolver ownership is an explicit migration, not an implicit
	// restart of an existing recursive service.
	if c.Program.DNS != nil && c.Program.DNS.Gate == nil || c.PreviousDNS != nil && c.PreviousDNS.Gate == nil {
		return nil, ErrMosDNSBinding
	}
	if _, err := ReadMosDNSVersion(ctx); err != nil {
		return nil, err
	}
	running, _, _, err := readRunningMosDNSConfig(ctx)
	if err != nil || !compiler.ValidOpenWrtDNSConfigName(running.ConfigFile) {
		return nil, ErrMosDNSBinding
	}
	if c.PreviousDNS != nil {
		plan := dnsGateSetPlan(c.PreviousDNS)
		if !bytes.HasPrefix(definitions, plan.NFTDefinitions()) {
			return nil, ErrMosDNSBinding
		}
		if _, err := ObserveMosDNSAddressSets(ctx, plan, 1); err != nil {
			return nil, err
		}
	}
	return &domain.OpenWrtDNSPreparation{ConfigFilename: running.ConfigFile, ConfigDigest: running.Config,
		OriginalDigest: dnsGateDigest(c.PreviousDNS), CandidateDigest: dnsGateDigest(c.Program.DNS)}, nil
}

func verifyDNSGateResolver(ctx context.Context, p PolicyPreparation) error {
	if !compiler.ValidOpenWrtDNSPreparation(p) || p.DNS == nil || p.DNS.OriginalDigest != dnsGateDigest(p.Candidate.PreviousDNS) || p.DNS.CandidateDigest != dnsGateDigest(p.Candidate.Program.DNS) {
		return ErrMosDNSBinding
	}
	if _, err := ReadMosDNSVersion(ctx); err != nil {
		return err
	}
	running, _, _, err := readRunningMosDNSConfig(ctx)
	if err != nil || running.ConfigFile != p.DNS.ConfigFilename || running.Config != p.DNS.ConfigDigest {
		return ErrMosDNSBinding
	}
	return nil
}

// AdmitDNSGateAnswer is called while the agent holds the installed-policy
// journal lock. It checks native routing and ownership on both sides of the
// atomic set update. A failed check must suppress the DNS answer.
func AdmitDNSGateAnswer(ctx context.Context, p PolicyPreparation, groups []domain.DNSGroupVersion, addresses []netip.Addr) (time.Time, error) {
	return admitDNSGateAnswer(ctx, p, groups, addresses, true)
}

// AdmitDNSGateAnswerVerified admits a DNS answer when the caller has already
// verified the active policy transition for the current journal record. For
// protected answers it still proves destination coverage, updates the kernel
// nftables set atomically and reads back the admitted elements before release.
func AdmitDNSGateAnswerVerified(ctx context.Context, p PolicyPreparation, groups []domain.DNSGroupVersion, addresses []netip.Addr) (time.Time, error) {
	return admitDNSGateAnswer(ctx, p, groups, addresses, false)
}

func admitDNSGateAnswer(ctx context.Context, p PolicyPreparation, groups []domain.DNSGroupVersion, addresses []netip.Addr, verifyTransition bool) (time.Time, error) {
	dns := p.Candidate.Program.DNS
	if dns == nil || dns.Gate == nil || len(addresses) > 512 {
		return time.Time{}, ErrMosDNSBinding
	}
	if !verifyTransition && len(groups) == 0 {
		return time.Now().Add(time.Duration(dns.TimeoutSeconds) * time.Second), nil
	}
	if !dnsGateAddressesCovered(p.Candidate.Program, groups, addresses) {
		return time.Time{}, ErrMosDNSBinding
	}
	if verifyTransition {
		if _, err := ObservePolicyTransition(ctx, p); err != nil {
			return time.Time{}, err
		}
	}
	plan := dnsGateSetPlan(dns)
	sets, err := ObserveMosDNSAddressSets(ctx, plan, 1)
	if err != nil {
		return time.Time{}, err
	}
	var batch strings.Builder
	expires := time.Now().Add(time.Duration(dns.TimeoutSeconds) * time.Second)
	for _, group := range groups {
		found := false
		for _, set := range sets {
			if set.Key.Group != group {
				continue
			}
			found = true
			name, _ := compiler.OpenWrtDNSSetIdentity(set.Key)
			for _, addr := range addresses {
				if !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" {
					return time.Time{}, ErrMosDNSBinding
				}
				if (set.Key.Family == domain.PathIPv4) != addr.Is4() {
					continue
				}
				// Existing evidence keeps its original expiry. Never shorten a
				// cached client's route; cap the answer to the read-back lifetime.
				present := false
				for _, member := range set.Members {
					if member.Address == addr {
						present = true
						if member.ExpiresAt.Before(expires) {
							expires = member.ExpiresAt
						}
						break
					}
				}
				if !present {
					fmt.Fprintf(&batch, "add element inet fw4 %s { %s timeout %ds }\n", name, addr, dns.TimeoutSeconds)
				}
			}
		}
		if !found {
			return time.Time{}, ErrMosDNSBinding
		}
	}
	if batch.Len() != 0 {
		cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-f", "-")
		cmd.Stdin = strings.NewReader(batch.String())
		cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
		cmd.Dir = "/"
		cmd.Stdout, cmd.Stderr = &boundedObservation{}, &boundedObservation{}
		cmd.WaitDelay = time.Second
		if err := cmd.Run(); err != nil {
			return time.Time{}, err
		}
		if verifyTransition {
			if _, err := ObservePolicyTransition(ctx, p); err != nil {
				return time.Time{}, err
			}
		}
		sets, err = ObserveMosDNSAddressSets(ctx, plan, 1)
		if err != nil {
			return time.Time{}, err
		}
	}
	for _, group := range groups {
		for _, addr := range addresses {
			found := false
			for _, set := range sets {
				if set.Key.Group != group {
					continue
				}
				for _, member := range set.Members {
					if member.Address == addr {
						found = true
						if member.ExpiresAt.Before(expires) {
							expires = member.ExpiresAt
						}
					}
				}
			}
			if !found {
				return time.Time{}, ErrMosDNSBinding
			}
		}
	}
	if !time.Now().Add(time.Second).Before(expires) {
		return time.Time{}, ErrMosDNSBinding
	}
	return expires, nil
}

func dnsGateAddressesCovered(p domain.OpenWrtPolicyProgram, groups []domain.DNSGroupVersion, addresses []netip.Addr) bool {
	program, err := compiler.OpenWrtEffectiveRouting(p)
	if err != nil || p.DNS == nil {
		return false
	}
	for _, group := range groups {
		for _, addr := range addresses {
			family := domain.PathIPv4
			if addr.Is6() {
				family = domain.PathIPv6
			}
			set, _ := compiler.OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: p.DNS.Scope, Group: group, Family: family})
			covered := false
			for _, route := range program.Routes {
				if route.DNSSet != set {
					continue
				}
				if route.DestinationSet != "" {
					for _, aset := range program.AddressSets {
						if aset.Name != route.DestinationSet {
							continue
						}
						for _, prefix := range aset.Prefixes {
							if prefix.Addr().BitLen() == addr.BitLen() && prefix.Contains(addr) {
								covered = true
								break
							}
						}
					}
					if covered {
						break
					}
					continue
				}
				if route.Destination.BitLen() == addr.BitLen() && route.Destination.Compare(addr) <= 0 && route.LastDestination().Compare(addr) >= 0 {
					covered = true
					break
				}
			}
			if !covered {
				return false
			}
		}
	}
	return true
}
