//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

// CollectInstalledLinuxDNSRuntime derives group pins from the current signed
// activation, then reads the live resolver and its owned sets. A browser policy
// change does not require an operator to copy its versions into inventory.
func (e RoutedExecutor) CollectInstalledLinuxDNSRuntime(ctx context.Context, reporter InventoryReporter, key ed25519.PrivateKey) []domain.DNSRuntimeObservation {
	scope := reporter.Scope.NodeRecoveryScope
	if ctx == nil || reporter.Source.Kind != domain.InventoryLinuxNetlink || !reporter.Scope.Valid() ||
		len(key) != ed25519.PrivateKeySize || e.DNS == nil || !e.stagedRouteLeasesMatch(scope) {
		return nil
	}
	step := compiler.StagedRouteStepID(compiler.StagedRouteScope{
		RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}, Platform: compiler.RoutePlatformLinux,
	}, domain.ActivateIngress)
	if step == "" {
		return nil
	}
	journal, err := openNodeJournalRaw(e.JournalDirectory)
	if err != nil {
		return nil
	}
	defer journal.close()
	file := linuxActivationFileForStep(step)
	cursor, hasCursor, err := readLinuxStageCursor(journal, key)
	if err != nil || hasCursor && cursor.Assignment.Scope != scope {
		return nil
	}
	if hasCursor {
		file = routeStageJournalFile("route-activate-", step, cursor.Assignment.Fence)
	}
	var hint linuxActivationRecord
	found, err := journal.readRecord(file, routeStageJournalLimit, &hint)
	if err != nil || !found {
		return nil
	}
	permit := hint.Intent.Permit
	assignment := permit.Assignment
	if permit.Target.StepID != step || permit.Target.Scope != scope || !e.acceptsLinuxActivation(permit, key) ||
		hasCursor && cursor.Assignment != assignment || assignment.AuthorityID != reporter.AuthorityID ||
		assignment.Epoch != reporter.AuthorityEpoch || assignment.AuthorityGeneration != reporter.AuthorityGeneration ||
		checkRouteAuthorityFence(journal, assignment, key) != nil {
		return nil
	}
	record, ok, artifact, err := e.readLinuxActivation(journal, file, permit, key)
	if err != nil || !ok || record.Receipt == nil || artifact.Linux.DNS == nil {
		return nil
	}
	dns := artifact.Linux.DNS
	if dns.Scope.Node != scope || dns.Scope.IngressPointID != reporter.Scope.IngressPointID {
		return nil
	}
	sets := e.readInstalledLinuxDNSSets(ctx, journal, record, artifact.Linux, key)
	return projectInstalledLinuxDNSRuntime(*dns, sets, time.Now().UTC())
}

func (e RoutedExecutor) readInstalledLinuxDNSSets(ctx context.Context, journal *nodeJournal, record linuxActivationRecord,
	staged *compiler.LinuxStagedPlan, key ed25519.PrivateKey) []domain.DNSAddressSet {
	profile, plan, err := e.linuxStageDNSPlan(staged)
	if err != nil {
		return nil
	}
	_, native, err := e.recordedLinuxStagePair(ctx, journal, record, staged.Program, key)
	if err != nil {
		return nil
	}
	sets, err := linuxnft.ObserveLinuxDNS(ctx, profile, plan, 1)
	if err != nil || linuxnft.ConfirmRoutedGeneration(ctx, e.Leases, native.Generation) != nil {
		return nil
	}
	return sets
}

func projectInstalledLinuxDNSRuntime(manifest domain.LinuxStagedDNSPlan, sets []domain.DNSAddressSet, now time.Time) []domain.DNSRuntimeObservation {
	result := make([]domain.DNSRuntimeObservation, 0, len(manifest.Groups))
	for _, group := range manifest.Groups {
		observation := domain.DNSRuntimeObservation{Resolver: manifest.Scope, Group: group.Version,
			Backend: domain.DNSRuntimeBackend(domain.InventoryLinuxNetlink), State: domain.DNSRuntimeUnavailable,
			Reason: domain.DNSRuntimeNativeUnverified, ObservedAt: now}
		sampleNativeDNSRuntime(&observation, sets, now)
		result = append(result, observation)
	}
	return result
}
