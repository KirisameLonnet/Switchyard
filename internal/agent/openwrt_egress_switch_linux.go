//go:build linux

package agent

import (
	"context"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

// ConfirmedOpenWrtPolicyProgram reads the verified OpenWrt policy preparation
// from the node's durable fw4 journal so node-egress-switch-watch only acts on
// a policy that was actually installed and verified for planHash.
func ConfirmedOpenWrtPolicyProgram(planHash string) (domain.OpenWrtPolicyPreparation, error) {
	if planHash == "" {
		return domain.OpenWrtPolicyPreparation{}, ErrEgressSwitchState
	}
	_, preparation, err := ConfirmedOpenWrtPolicyProgramForScope(domain.NodeRecoveryScope{}, planHash)
	return preparation, err
}

// ConfirmedOpenWrtPolicyProgramForScope reads the verified OpenWrt policy
// preparation from the node's durable fw4 journal. When scope fields are set,
// the verified permit must match that scope. When planHash is empty, the
// currently active verified policy's planHash is returned so
// node-egress-switch-watch can follow newly confirmed revisions without
// requiring manual config edits.
func ConfirmedOpenWrtPolicyProgramForScope(scope domain.NodeRecoveryScope, planHash string) (string, domain.OpenWrtPolicyPreparation, error) {
	var empty domain.OpenWrtPolicyPreparation
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	journal, err := openNodeJournalShared(ctx, openWrtFW4JournalDir)
	if err != nil {
		return "", empty, err
	}
	defer journal.close()
	record, err := readOpenWrtPolicyRecord(journal)
	if err != nil || record.Phase != "verified" || len(record.Permit.PlanHash) != 64 {
		return "", empty, ErrEgressSwitchState
	}
	if scope.TenantID != "" && record.Permit.TenantID != scope.TenantID ||
		scope.NodeID != "" && record.Permit.NodeID != scope.NodeID ||
		scope.NamespaceID != "" && record.Permit.NamespaceID != scope.NamespaceID {
		return "", empty, ErrEgressSwitchState
	}
	if planHash != "" && record.Permit.PlanHash != planHash {
		return "", empty, ErrEgressSwitchState
	}
	return record.Permit.PlanHash, record.Plan.Preparation, nil
}

// OpenWrtSwitchDataplane applies local egress-switch decisions to the verdict
// maps of a verified OpenWrt fw4 policy program.
type OpenWrtSwitchDataplane struct {
	NFTPath     string
	Preparation domain.OpenWrtPolicyPreparation
}

func (d OpenWrtSwitchDataplane) Select(ctx context.Context, groupID string, position domain.SelectorPosition) error {
	return openwrt.SetPolicySelector(ctx, d.NFTPath, d.Preparation, groupID, position)
}

func (d OpenWrtSwitchDataplane) Read(ctx context.Context, groupID string) (domain.SelectorPosition, bool, error) {
	return openwrt.ReadPolicySelector(ctx, d.NFTPath, d.Preparation.Candidate.Program.Routing, groupID)
}

func (d OpenWrtSwitchDataplane) Restore(ctx context.Context, groupID string, position domain.SelectorPosition) error {
	return openwrt.RestorePolicySelector(ctx, d.NFTPath, d.Preparation, groupID, position)
}

func (d OpenWrtSwitchDataplane) Block(ctx context.Context, groupID string) error {
	return openwrt.BlockPolicySelector(ctx, d.NFTPath, d.Preparation, groupID)
}
