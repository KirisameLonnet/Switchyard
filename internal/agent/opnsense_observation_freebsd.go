//go:build freebsd

package agent

import (
	"context"
	"errors"
	"reflect"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

type OPNsenseConfirmation struct {
	Assignment OPNsenseAssignment
	Receipt    domain.SignedOPNsenseInstallation
}

var ErrOPNsenseObservationDrift = errors.New("current OPNsense rules or gateway differ from the confirmed scope")

// ObserveConfirmedOPNsenseGateway matches the current authorized confirmation
// to the durable local checkpoint, then reads the current native gateway, PF,
// management path and state boundaries without mutating the firewall.
func ObserveConfirmedOPNsenseGateway(ctx context.Context, management opnsense.ManagementPath,
	authorize func(context.Context) (OPNsenseConfirmation, error),
) (OPNsenseInstallResult, error) {
	var empty OPNsenseInstallResult
	if ctx == nil || authorize == nil {
		return empty, ErrOPNsenseNode
	}
	confirmed, err := authorize(ctx)
	if err != nil {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	a, receipt := confirmed.Assignment, confirmed.Receipt.Installation
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	if a.Policy != nil {
		result, err := observeConfirmedOPNsensePolicy(ctx, journal, management, a, receipt)
		if err != nil {
			return empty, err
		}
		current, err := authorize(ctx)
		if err != nil || !reflect.DeepEqual(confirmed, current) {
			return empty, errors.Join(ErrOPNsenseNode, err)
		}
		result.ObservedAt = time.Now().UTC()
		return result, nil
	}
	var record opnsenseJournalRecord
	found, err := journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &record)
	if err != nil || !found || !record.valid() || record.Phase != "verified" ||
		!reflect.DeepEqual(record.Permit, a.Permit) || !reflect.DeepEqual(record.Permit, receipt.Permit) ||
		record.Result.RulesDigest != receipt.RulesDigest || record.Result.Management != receipt.ManagementDigest {
		return empty, ErrOPNsenseNode
	}
	active, err := opnsense.ObserveGatewayBatch(ctx, a.Rules, true)
	if err != nil {
		return empty, errors.Join(ErrOPNsenseObservationDrift, err)
	}
	if err := opnsense.VerifyIngressBoundary(ctx, a.Ingress, active); err != nil {
		return empty, err
	}
	if _, err := opnsense.CheckGatewayStates(ctx, a.Rules); err != nil {
		return empty, err
	}
	if err := opnsense.CheckGatewayPaths(ctx, active, false, a.ReturnRoutes); err != nil {
		return empty, err
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, a.DataDevices)
	if err != nil || path != record.Path {
		return empty, opnsense.ErrManagementPath
	}
	again, err := opnsense.ObserveGatewayBatch(ctx, a.Rules, true)
	if err != nil || !reflect.DeepEqual(active, again) {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	observedAt := time.Now().UTC()
	current, err := authorize(ctx)
	if err != nil || !reflect.DeepEqual(confirmed, current) {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	result := *record.Result
	result.ObservedAt = observedAt
	result.RulesDigest = active[0].PFRulesDigest
	return result, nil
}

func observeConfirmedOPNsensePolicy(ctx context.Context, journal *nodeJournal, management opnsense.ManagementPath,
	a OPNsenseAssignment, receipt domain.OPNsenseInstallation,
) (OPNsenseInstallResult, error) {
	var empty OPNsenseInstallResult
	record, err := readOPNsensePolicy(journal)
	if err != nil || record.Phase != "verified" ||
		!reflect.DeepEqual(record.Permit, a.Permit) || !reflect.DeepEqual(record.Permit, receipt.Permit) ||
		!reflect.DeepEqual(record.Preparation, *a.Policy) || record.Result.RulesDigest != receipt.RulesDigest || record.Management != receipt.ManagementDigest {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	digest, err := opnsense.ObservePolicy(ctx, record.Preparation)
	if err != nil || digest != receipt.RulesDigest {
		return empty, errors.Join(ErrOPNsenseObservationDrift, err)
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, a.DataDevices)
	if err != nil || path != record.Management {
		return empty, errors.Join(opnsense.ErrManagementPath, err)
	}
	again, err := opnsense.ObservePolicy(ctx, record.Preparation)
	if err != nil || again != digest {
		return empty, errors.Join(ErrOPNsenseObservationDrift, err)
	}
	return *record.Result, nil
}
