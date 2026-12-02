//go:build linux

package agent

import (
	"context"

	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

// VerifyOpenWrtPolicyExecution requires the independent local recovery
// process and checks that the management path is outside the candidate.
func VerifyOpenWrtPolicyExecution(ctx context.Context, management openwrt.ManagementPath, preparation domain.OpenWrtPolicyPreparation) error {
	j, err := openNodeJournalRaw(openWrtFW4JournalDir)
	if err != nil {
		return err
	}
	defer j.close()
	if err := requireOpenWrtWatch(j); err != nil {
		return err
	}
	_, err = verifyOpenWrtPolicyManagement(ctx, management, preparation, "")
	return err
}
