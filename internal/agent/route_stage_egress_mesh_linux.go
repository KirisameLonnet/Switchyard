//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxroute"
)

type meshEgressJournal struct {
	Scope         domain.NodeRecoveryScope `json:"scope"`
	ResourceID    string                   `json:"resourceId"`
	ProgramDigest string                   `json:"programSha256"`
}

func (e RoutedExecutor) provisionLinuxMeshEgress(ctx context.Context, journal *nodeJournal, permit domain.RouteStagePermit,
	authorize func(context.Context) ([]byte, error), artifact compiler.StagedRouteNodeArtifact,
) error {
	plan := artifact.Linux
	if plan == nil || len(plan.MeshEgress) == 0 {
		return nil
	}
	prerouting, forwarding := e.Leases.Prerouting, e.Leases.Forwarding
	if e.MeshRoutePool == nil || !e.MeshRoutePool.Valid() ||
		!stageLeaseMatchesChain(prerouting, plan.Program.Prerouting) || !stageLeaseMatchesChain(forwarding, plan.Program.Forwarding) {
		return linuxroute.ErrMeshLease
	}
	if err := e.observeLinuxMeshReturn(ctx, plan.MeshReturn); err != nil {
		return err
	}
	wanted, file, err := meshEgressRecord(permit, plan, *e.MeshRoutePool)
	if err != nil {
		return err
	}
	var previous meshEgressJournal
	exists, err := journal.readRecord(file, routeStageJournalLimit, &previous)
	if err != nil || exists && previous != wanted {
		return ErrJournal
	}
	record := func() error {
		if exists {
			return nil
		}
		return journal.writeRecord(file, routeStageJournalLimit, wanted)
	}
	live := func(ctx context.Context) error {
		raw, err := authorize(ctx)
		if err != nil {
			return err
		}
		_, _, err = compiler.VerifyStagedRoutePermit(raw, permit, time.Now())
		return err
	}
	return linuxroute.InstallOwnedMeshEgress(ctx, prerouting.Device, prerouting.Inode, plan.Program, plan.MeshEgress,
		*e.MeshRoutePool, exists, record, live)
}

func meshEgressRecord(permit domain.RouteStagePermit, plan *compiler.LinuxStagedPlan, pool domain.LinuxMeshPool) (meshEgressJournal, string, error) {
	programs, err := linuxroute.MeshLeasePrograms(plan.Program, plan.MeshEgress, pool)
	if err != nil {
		return meshEgressJournal{}, "", err
	}
	raw, err := json.Marshal(programs)
	if err != nil {
		return meshEgressJournal{}, "", err
	}
	digest := sha256.Sum256(raw)
	wanted := meshEgressJournal{permit.Target.Scope, permit.Assignment.Release.ResourceID, hex.EncodeToString(digest[:])}
	key, err := json.Marshal(wanted)
	if err != nil {
		return meshEgressJournal{}, "", err
	}
	hash := sha256.Sum256(key)
	return wanted, "mesh-egress-" + hex.EncodeToString(hash[:]) + ".json", nil
}

func (e RoutedExecutor) linuxMeshRetirement(journal *nodeJournal, permit domain.RouteStagePermit, signer ed25519.PrivateKey,
) (*compiler.LinuxStagedPlan, string, error) {
	if e.MeshRoutePool == nil || !e.MeshRoutePool.Valid() || permit.Assignment.PredecessorDigest == "" {
		return nil, "", linuxroute.ErrMeshLease
	}
	previous, artifact, err := e.linuxStagePredecessor(journal, permit.Assignment, signer)
	if err != nil || artifact.Linux == nil || len(artifact.Linux.MeshEgress) == 0 ||
		previous.Intent.Permit.Assignment.Release.ResourceID != permit.Assignment.Release.ResourceID {
		return nil, "", errors.Join(linuxroute.ErrMeshLease, err)
	}
	owned, file, err := meshEgressRecord(previous.Intent.Permit, artifact.Linux, *e.MeshRoutePool)
	if err != nil {
		return nil, "", err
	}
	var stored meshEgressJournal
	found, err := journal.readRecord(file, routeStageJournalLimit, &stored)
	if err != nil || !found || stored != owned {
		return nil, "", errors.Join(ErrJournal, err)
	}
	return artifact.Linux, owned.ProgramDigest, nil
}
