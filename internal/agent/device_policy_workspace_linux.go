//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
	"switchyard/internal/platform/linuxroute"
)

func (e RoutedExecutor) ProveLinuxDevicePolicyTarget(ctx context.Context, challenge domain.DevicePolicyTargetChallenge,
	profile compiler.LinuxDevicePolicyCapabilities, clientInterfaces []string, key ed25519.PrivateKey,
) (domain.SignedDevicePolicyTargetResult, error) {
	scope := challenge.Scope
	if !challenge.Valid() || !e.stagedRouteLeasesMatch(scope) || e.ReturnTable != profile.ReturnTable ||
		profile.Model.Scope != scope || profile.ProgramDigest != "" || profile.WithdrawalOf != "" {
		return domain.SignedDevicePolicyTargetResult{}, domain.ErrDevicePolicyTargetProof
	}
	base, err := e.neutralLinuxDevicePolicyBase(ctx, profile.Model)
	if errors.Is(err, linuxnft.ErrDrift) {
		return domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{Challenge: challenge, ObservedAt: time.Now().UTC(), FailureCode: "occupied"}, key)
	}
	if err != nil {
		return domain.SignedDevicePolicyTargetResult{}, err
	}
	profile.Model.Prerouting.BaseDigest, profile.Model.Forwarding.BaseDigest = base.Prerouting, base.Forwarding
	collector := LinuxInventoryCollector{NamespaceDevice: e.Leases.Prerouting.Device, NamespaceInode: e.Leases.Prerouting.Inode,
		ClientInterfaces: clientInterfaces, DiscoverClients: len(clientInterfaces) == 0}
	census, err := collector.Collect(ctx)
	if err != nil || census.Clients == nil {
		return domain.SignedDevicePolicyTargetResult{}, errors.Join(domain.ErrDevicePolicyTargetProof, err)
	}
	profile.Model.Sources = []domain.LinuxForwardBlock{}
	for _, row := range census.Clients.Clients {
		if row.Client.Visibility != domain.SubjectIndividual {
			continue
		}
		for _, address := range row.Client.Addresses {
			host, err := netip.ParsePrefix(address)
			if err != nil || host.Bits() != host.Addr().BitLen() {
				return domain.SignedDevicePolicyTargetResult{}, domain.ErrDevicePolicyTargetProof
			}
			profile.Model.Sources = append(profile.Model.Sources, domain.LinuxForwardBlock{Interface: row.Interface, Source: host})
		}
	}
	if len(profile.Model.Sources) == 0 {
		return domain.SignedDevicePolicyTargetResult{}, domain.ErrDevicePolicyTargetProof
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		return domain.SignedDevicePolicyTargetResult{}, err
	}
	if _, err := compiler.LinuxDevicePolicyTargetInputs(challenge, raw); err != nil {
		return domain.SignedDevicePolicyTargetResult{}, err
	}
	return domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{Challenge: challenge, ObservedAt: time.Now().UTC(), Linux: raw}, key)
}

func (e RoutedExecutor) neutralLinuxDevicePolicyBase(ctx context.Context, model compiler.LinuxDevicePolicyModel) (linuxnft.RoutedPreparation, error) {
	identity := domain.LinuxRoutedProgram{NodeID: model.Scope.NodeID, NamespaceID: model.Scope.NamespaceID, NFTVersion: model.NFTVersion,
		Prerouting: model.Prerouting, Forwarding: model.Forwarding, DevicePolicy: &domain.LinuxRoutedDevicePolicy{Scope: model.Destinations}}
	return linuxnft.ObserveNeutralRouted(ctx, e.NFTPath, model.Scope.TenantID, e.Leases, identity)
}

func (e RoutedExecutor) PrepareLinuxDevicePolicy(ctx context.Context, job domain.PolicyPreparationJob,
	prior domain.RouteStageCurrent, key ed25519.PrivateKey,
) ([]byte, error) {
	var baseline compiler.LinuxDevicePolicyCapabilities
	if !e.stagedRouteLeasesMatch(job.Scope) || json.Unmarshal(job.Baseline.Capabilities.Content, &baseline) != nil || baseline.ReturnTable != e.ReturnTable {
		return nil, domain.ErrPolicyPreparation
	}
	base, err := e.linuxDevicePolicyBase(ctx, job, baseline, prior, key)
	if err != nil {
		return nil, fmt.Errorf("verify current nftables state: %w", err)
	}
	prepared, plan, err := compiler.PlanLinuxDevicePreparation(job, base.Prerouting, base.Forwarding)
	if err != nil {
		return nil, fmt.Errorf("compile device policy: %w", err)
	}
	if _, err := linuxnft.PrepareRouted(ctx, e.NFTPath, job.Scope.TenantID, e.Leases, plan.Program); err != nil {
		return nil, fmt.Errorf("check nftables candidate: %w", err)
	}
	ns := e.Leases.Prerouting
	if _, err := linuxroute.InspectEgressProgram(ctx, plan.Program, ns.Device, ns.Inode); err != nil {
		return nil, fmt.Errorf("verify outbound routing: %w", err)
	}
	if plan.Return != nil {
		if _, err := linuxroute.InspectReturnProgram(ctx, plan.Program, *plan.Return, ns.Device, ns.Inode); err != nil {
			return nil, fmt.Errorf("verify reply routing: %w", err)
		}
	}
	return json.Marshal(prepared)
}

func (e RoutedExecutor) linuxDevicePolicyBase(ctx context.Context, job domain.PolicyPreparationJob, baseline compiler.LinuxDevicePolicyCapabilities,
	prior domain.RouteStageCurrent, key ed25519.PrivateKey,
) (linuxnft.RoutedPreparation, error) {
	var empty linuxnft.RoutedPreparation
	if job.BaseRevision == 0 {
		base, err := e.neutralLinuxDevicePolicyBase(ctx, baseline.Model)
		if err != nil || base.Prerouting != baseline.Model.Prerouting.BaseDigest || base.Forwarding != baseline.Model.Forwarding.BaseDigest {
			return empty, errors.Join(linuxnft.ErrDrift, err)
		}
		return base, nil
	}
	permit := prior.Permit
	a := permit.Assignment
	if !prior.Recorded || !permit.Valid() || permit.Target.Stage != domain.ActivateIngress || a.Scope != job.Scope ||
		a.Release.ResourceID != job.ResourceID || a.Release.Revision != job.BaseRevision || job.Admission == nil ||
		a.AuthorityID != job.Admission.Authority.ID || a.Epoch != job.Admission.Authority.Epoch || a.AuthorityGeneration != job.Admission.Authority.Generation {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, a, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	record, found, artifact, err := e.readLinuxActivation(journal, linuxActivationFile(permit), permit, key)
	if err != nil || !found || record.Receipt == nil || artifact.Linux == nil || compiler.LinuxRoutedProgramDigest(artifact.Linux.Program) != baseline.ProgramDigest {
		return empty, errors.Join(domain.ErrRouteStageObservation, err)
	}
	_, observed, err := e.recordedLinuxStagePair(ctx, journal, record, artifact.Linux.Program, key)
	if err != nil {
		return empty, err
	}
	return linuxnft.RoutedPreparation{Generation: observed.Generation, Prerouting: observed.Prerouting.Digest, Forwarding: observed.Forwarding.Digest}, nil
}
