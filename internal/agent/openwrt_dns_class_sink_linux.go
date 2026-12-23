//go:build linux

package agent

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

// ensureDNSClassSink rebuilds the sink of the verified installation. The sink is
// created with ip and does not survive a reboot, so the gate calls this before
// it listens. Every class-marked socket reads the sink back before it opens.
func ensureDNSClassSink(ctx context.Context, program domain.OpenWrtPolicyProgram) error {
	marks, err := compiler.OpenWrtDNSClassMarks(program)
	if err != nil || len(marks) == 0 {
		return err
	}
	return openwrt.ApplyDNSClassSink(ctx, *program.DNS.Gate.UpstreamSink, marks)
}

// errDNSClassSinkPending reports that the installation could not be determined
// yet, so the rebuild has to be tried again.
var errDNSClassSinkPending = errors.New("DNS class sink rebuild waits for a settled installation")

// rebuildDNSClassSink reads the verified record, if any, and recreates its
// sink. It returns nil only when the sink exists or nothing is installed.
func rebuildDNSClassSink(ctx context.Context, journal string, listen netip.AddrPort) error {
	openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	j, err := openNodeJournalShared(openCtx, journal)
	cancel()
	if err != nil {
		return errDNSClassSinkPending
	}
	defer j.close()
	record, err := readOpenWrtPolicyRecord(j)
	if err != nil || record.Phase != "" && record.Phase != "restored" && record.Phase != "verified" {
		return errDNSClassSinkPending
	}
	if record.Phase != "verified" {
		return nil
	}
	program := record.Plan.Preparation.Candidate.Program
	if program.DNS == nil || program.DNS.Gate == nil || program.DNS.Gate.Listen != listen {
		return nil
	}
	return ensureDNSClassSink(ctx, program)
}
