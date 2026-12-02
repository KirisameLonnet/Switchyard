//go:build freebsd

package agent

import (
	"context"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func CollectInstalledOPNsenseDNSRuntime(ctx context.Context, reporter InventoryReporter) []domain.DNSRuntimeObservation {
	if ctx == nil || reporter.Source.Kind != domain.InventoryOPNsenseConfigd || !reporter.Scope.Valid() {
		return nil
	}
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return nil
	}
	defer journal.close()
	record, err := readOPNsensePolicy(journal)
	if err != nil || record.Phase != "verified" || record.Permit.AuthorityEpoch != reporter.AuthorityEpoch ||
		record.Permit.AuthorityGeneration != reporter.AuthorityGeneration || record.Preparation.Program.DNS == nil {
		return nil
	}
	p := record.Preparation
	resolver := p.Program.Model.DNSResolver.Scope
	if resolver.Node != reporter.Scope.NodeRecoveryScope || resolver.IngressPointID != reporter.Scope.IngressPointID {
		return nil
	}
	start := time.Now().UTC()
	sets, err := opnsense.ObservePolicyDNSAddressSets(ctx, p, uint64(start.UnixNano()))
	now := time.Now().UTC()
	result := make([]domain.DNSRuntimeObservation, 0, len(p.Program.DNS.Groups))
	for _, group := range p.Program.DNS.Groups {
		observation := domain.DNSRuntimeObservation{Resolver: resolver, Group: group.Version, Backend: domain.DNSRuntimeBackend(reporter.Source.Kind),
			State: domain.DNSRuntimeUnavailable, Reason: domain.DNSRuntimeNativeUnverified, ObservedAt: now}
		if err == nil {
			sampleNativeDNSRuntime(&observation, sets, now)
		}
		result = append(result, observation)
	}
	return result
}
