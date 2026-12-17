//go:build linux

package agent

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"switchyard/internal/dnsgate"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

type openWrtDNSGateSession struct {
	record  openWrtPolicyRecord
	journal *nodeJournal
}

func (s *openWrtDNSGateSession) Policy() domain.OpenWrtDNSPolicy {
	return *s.record.Plan.Preparation.Candidate.Program.DNS
}
func (s *openWrtDNSGateSession) Close() {
	if s.journal != nil {
		s.journal.close()
		s.journal = nil
	}
}
func (s *openWrtDNSGateSession) Admit(ctx context.Context, groups []domain.DNSGroupVersion, addresses []netip.Addr) (time.Time, error) {
	j, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return time.Time{}, err
	}
	s.journal = j
	current, err := readOpenWrtPolicyRecord(j)
	if err != nil || current.Phase != "verified" || current.Permit != s.record.Permit || current.BootID != s.record.BootID ||
		current.Result == nil || *current.Result != *s.record.Result {
		return time.Time{}, dnsgate.ErrUnverified
	}
	return openwrt.AdmitDNSGateAnswer(ctx, current.Plan.Preparation, groups, addresses)
}

// ServeOpenWrtDNSGate consumes only the verified installation journal written
// by the authorized node executor. Listen is operational placement, not a
// second source of policy intent.
func ServeOpenWrtDNSGate(ctx context.Context, listen netip.AddrPort) error {
	var failures dnsgate.FailureCounter
	gate := dnsgate.Gate{Exchange: dnsgate.Exchange, Bind: func(b domain.DNSClassUpstreamBinding, s *domain.DNSClassSink) (dnsgate.ExchangeFunc, error) {
		return bindDNSClass(b, s)
	},
		OnUpstreamFailure: func(_ context.Context, upstream netip.AddrPort, bound bool, err error) {
			failures.Add()
			slog.Warn("DNS gate upstream exchange failed", "upstream", upstream, "bound", bound, "total", failures.Count(), "error", err)
		}}
	gate.Begin = func(ctx context.Context, client netip.Addr) (dnsgate.Session, error) {
		j, err := openNodeJournal(openWrtFW4JournalDir)
		if err != nil {
			return nil, err
		}
		defer j.close()
		r, err := readOpenWrtPolicyRecord(j)
		if err != nil || r.Phase != "verified" {
			return nil, dnsgate.ErrUnverified
		}
		boot, err := openWrtBootID()
		if err != nil || r.BootID != boot {
			return nil, dnsgate.ErrUnverified
		}
		dns := r.Plan.Preparation.Candidate.Program.DNS
		if dns == nil || dns.Gate == nil || dns.Gate.Listen != listen {
			return nil, dnsgate.ErrUnverified
		}
		// A loopback forwarder is explicitly aggregate scope. Its address is
		// never substituted for a client subject or ingress identity.
		known := slices.Contains(dns.Gate.Forwarders, client)
		for _, prefix := range dns.ClientNetworks {
			known = known || prefix.Contains(client)
		}
		if !known {
			return nil, dnsgate.ErrUnverified
		}
		if _, err := openwrt.ObservePolicyTransition(ctx, r.Plan.Preparation); err != nil {
			return nil, err
		}
		return &openWrtDNSGateSession{record: r}, nil
	}
	return dnsgate.Serve(ctx, listen, gate)
}
