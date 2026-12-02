//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	programs, err := linuxroute.MeshLeasePrograms(plan.Program, plan.MeshEgress, *e.MeshRoutePool)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(programs)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	wanted := meshEgressJournal{permit.Target.Scope, permit.Assignment.Release.ResourceID, hex.EncodeToString(digest[:])}
	key, err := json.Marshal(wanted)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(key)
	file := "mesh-egress-" + hex.EncodeToString(hash[:]) + ".json"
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
