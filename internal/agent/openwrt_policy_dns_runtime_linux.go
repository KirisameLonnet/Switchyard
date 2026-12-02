//go:build linux

package agent

import (
	"context"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

// CollectInstalledOpenWrtDNSRuntime reads the exact local checkpoint used by
// the native executor. Inventory does not need to duplicate group versions.
func CollectInstalledOpenWrtDNSRuntime(ctx context.Context, reporter InventoryReporter) []domain.DNSRuntimeObservation {
	if ctx == nil || reporter.Source.Kind != domain.InventoryOpenWrtNetifd || !reporter.Scope.Valid() {
		return nil
	}
	journal, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return nil
	}
	defer journal.close()
	record, err := readOpenWrtPolicyRecord(journal)
	if err != nil || record.Phase != "verified" || record.Permit.Epoch != reporter.AuthorityEpoch {
		return nil
	}
	preparation := record.Plan.Preparation
	dns := preparation.Candidate.Program.DNS
	if dns == nil || dns.Scope.Node != reporter.Scope.NodeRecoveryScope || dns.Scope.IngressPointID != reporter.Scope.IngressPointID {
		return nil
	}
	sets, err := openwrt.ObserveOpenWrtPolicyDNS(ctx, preparation)
	now := time.Now().UTC()
	result := domain.DNSRuntimeObservation{Resolver: dns.Scope, Group: dns.Group.Version, Backend: domain.DNSRuntimeBackend(reporter.Source.Kind),
		State: domain.DNSRuntimeUnavailable, Reason: domain.DNSRuntimeNativeUnverified, ObservedAt: now}
	if err == nil {
		sampleNativeDNSRuntime(&result, sets, now)
	}
	return []domain.DNSRuntimeObservation{result}
}
