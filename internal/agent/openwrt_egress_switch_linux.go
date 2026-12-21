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
	var empty domain.OpenWrtPolicyPreparation
	if planHash == "" {
		return empty, ErrEgressSwitchState
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	journal, err := openNodeJournalShared(ctx, openWrtFW4JournalDir)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	record, err := readOpenWrtPolicyRecord(journal)
	if err != nil || record.Phase != "verified" || record.Permit.PlanHash != planHash {
		return empty, ErrEgressSwitchState
	}
	return record.Plan.Preparation, nil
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
