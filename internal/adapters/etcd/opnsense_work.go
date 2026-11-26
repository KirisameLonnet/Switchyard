package etcd

import (
	"go.etcd.io/etcd/api/v3/mvccpb"

	"switchyard/internal/domain"
)

func (s *Store) opnsenseWorkReadback(node *domain.RoutedNodeStatus, work workRecord, desired uint64,
	scope domain.NodeRecoveryScope, watermark *mvccpb.KeyValue,
) string {
	if watermark == nil {
		return ""
	}
	node.Phase = domain.RoutedInstallUnknown
	proof, valid := decodeOPNsenseReceipt(watermark, s.writer.head, scope)
	p := proof.Installation.Permit
	if !valid || p.ReleaseResourceID != work.ResourceID || p.TargetRevision > desired ||
		p.TargetRevision == work.Revision && (p.ReleaseWorkID != work.WorkID || p.PlanHash != work.PlanHash || p.ArtifactDigest != work.ArtifactDigest) {
		return ""
	}
	node.ConfirmedRevision = p.TargetRevision
	node.ObservedDigest = digestBytes([]byte("switchyard.opnsense-readback.v1\x00" +
		proof.Installation.RulesDigest + proof.Installation.ManagementDigest))
	switch {
	case p.TargetRevision == work.Revision:
		node.Phase = domain.RoutedInstallConfirmed
	case p.TargetRevision > work.Revision:
		node.Phase = domain.RoutedInstallSuperseded
	default:
		node.Phase = domain.RoutedInstallAwaiting
	}
	history, _ := opnsenseReceiptKeys(s.root, scope, p.OperationID)
	return history
}
