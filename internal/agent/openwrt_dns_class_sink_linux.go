//go:build linux

package agent

import (
	"context"
	"net/netip"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

// ensureDNSClassSink rebuilds the sink of the verified installation. The sink is
// created with ip and does not survive a reboot, so the gate calls this before
// it listens: no class-marked socket can exist before the sink does.
func ensureDNSClassSink(ctx context.Context, program domain.OpenWrtPolicyProgram) error {
	marks, err := compiler.OpenWrtDNSClassMarks(program)
	if err != nil || len(marks) == 0 {
		return err
	}
	return openwrt.ApplyDNSClassSink(ctx, *program.DNS.Gate.UpstreamSink, marks)
}

// rebuildDNSClassSink reads the verified record, if any, and recreates its
// sink. With no verified installation there is nothing to rebuild.
func rebuildDNSClassSink(ctx context.Context, listen netip.AddrPort) error {
	openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	j, err := openNodeJournalShared(openCtx, openWrtFW4JournalDir)
	cancel()
	if err != nil {
		return nil
	}
	defer j.close()
	record, err := readOpenWrtPolicyRecord(j)
	if err != nil || record.Phase != "verified" {
		return nil
	}
	program := record.Plan.Preparation.Candidate.Program
	if program.DNS == nil || program.DNS.Gate == nil || program.DNS.Gate.Listen != listen {
		return nil
	}
	return ensureDNSClassSink(ctx, program)
}
