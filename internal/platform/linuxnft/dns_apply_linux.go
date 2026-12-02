//go:build linux

package linuxnft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

// LinuxDNSRestart is implemented by the node supervisor for this dedicated
// profile. It returns after the new process has written the profile pidfile.
// A zero oldPID means the previous managed process already exited.
type LinuxDNSRestart func(ctx context.Context, profile LinuxDNSProfile, oldPID int) error

type LinuxDNSPreparation struct {
	ProfileSHA256   string `json:"profileSha256"`
	BaseSHA256      string `json:"baseSha256"`
	BeforeSHA256    string `json:"beforeSha256"`
	CandidateSHA256 string `json:"candidateSha256"`
}

// PrepareLinuxDNS syntax-checks exactly the candidate include and the nft set
// batch against the observed profile. It does not alter the native state.
func PrepareLinuxDNS(ctx context.Context, profile LinuxDNSProfile, previous *LinuxDNSPlan, candidate LinuxDNSPlan) (LinuxDNSPreparation, error) {
	var empty LinuxDNSPreparation
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before, err := linuxDNSBefore(profile, previous, candidate)
	if err != nil {
		return empty, fmt.Errorf("select prior DNS version: %w", err)
	}
	dir, err := openLinuxDNSProfile(profile)
	if err != nil {
		return empty, fmt.Errorf("open DNS profile: %w", err)
	}
	defer dir.Close()
	base, _, err := inspectLinuxDNSProfile(profile, dir, before)
	if err != nil {
		return empty, fmt.Errorf("inspect running DNS profile: %w", err)
	}
	if err := verifyLinuxDNSAttachment(ctx, profile); err != nil {
		return empty, err
	}
	config, err := linuxDNSCandidate(profile, base, candidate.include)
	if err != nil {
		return empty, err
	}
	if !LinuxDnsmasqSupportsNFTSet(ctx, profile.DnsmasqPath) {
		return empty, fmt.Errorf("native Dnsmasq lacks nftset: %w", ErrLinuxDNSBinding)
	}
	if _, err := runNFT(ctx, profile.DnsmasqPath, config, "--test", "--conf-file=/dev/stdin"); err != nil {
		return empty, fmt.Errorf("native Dnsmasq syntax check: %w", err)
	}
	if len(candidate.sets) != 0 {
		if _, err := runNFT(ctx, profile.NFTPath, candidate.nftBatch(), "--check", "-f", "-"); err != nil {
			return empty, err
		}
	}
	return linuxDNSPreparation(profile, base, before, candidate), nil
}

func ApplyLinuxDNS(ctx context.Context, profile LinuxDNSProfile, previous *LinuxDNSPlan, candidate LinuxDNSPlan,
	prepared LinuxDNSPreparation, restart LinuxDNSRestart,
) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before, err := linuxDNSBefore(profile, previous, candidate)
	if err != nil || restart == nil {
		return ErrLinuxDNSBinding
	}
	dir, err := lockLinuxDNSProfile(profile)
	if err != nil {
		return err
	}
	defer dir.Close()
	base, process, err := inspectLinuxDNSProfile(profile, dir, before)
	if err != nil {
		// An already confirmed candidate is a repeat of the same operation.
		base, _, candidateErr := inspectLinuxDNSProfile(profile, dir, candidate.include)
		if candidateErr != nil || prepared != linuxDNSPreparation(profile, base, before, candidate) {
			return err
		}
		return verifyLinuxDNSPlanSets(ctx, profile, candidate)
	}
	if prepared != linuxDNSPreparation(profile, base, before, candidate) {
		return ErrLinuxDNSConflict
	}
	if previous != nil {
		if err := verifyLinuxDNSPlanSets(ctx, profile, *previous); err != nil {
			return err
		}
	}
	if err := changeLinuxDNSSets(ctx, profile, candidate, false); err != nil {
		return err
	}
	applyErr := setLinuxDNSIncludeAndReload(ctx, profile, dir, base, before, candidate.include, process, restart)
	if applyErr == nil {
		applyErr = verifyLinuxDNSPlanSets(ctx, profile, candidate)
	}
	if applyErr != nil {
		recovery, cancel := linuxDNSRecoveryContext(ctx)
		defer cancel()
		if err := restoreLinuxDNS(recovery, profile, dir, base, before, candidate.include, restart); err != nil {
			return errors.Join(applyErr, err)
		}
		return errors.Join(applyErr, changeLinuxDNSSets(recovery, profile, candidate, true))
	}
	return nil
}

func RollbackLinuxDNS(ctx context.Context, profile LinuxDNSProfile, previous *LinuxDNSPlan, candidate LinuxDNSPlan, restart LinuxDNSRestart) error {
	return rollbackLinuxDNS(ctx, profile, previous, candidate, nil, restart)
}

// RollbackPreparedLinuxDNS can replay after the resolver was restored but
// before all candidate sets were retired. The approved base must still match.
func RollbackPreparedLinuxDNS(ctx context.Context, profile LinuxDNSProfile, previous *LinuxDNSPlan, candidate LinuxDNSPlan,
	prepared LinuxDNSPreparation, restart LinuxDNSRestart,
) error {
	return rollbackLinuxDNS(ctx, profile, previous, candidate, &prepared, restart)
}

func rollbackLinuxDNS(ctx context.Context, profile LinuxDNSProfile, previous *LinuxDNSPlan, candidate LinuxDNSPlan,
	prepared *LinuxDNSPreparation, restart LinuxDNSRestart,
) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before, err := linuxDNSBefore(profile, previous, candidate)
	if err != nil || restart == nil {
		return ErrLinuxDNSBinding
	}
	dir, err := lockLinuxDNSProfile(profile)
	if err != nil {
		return err
	}
	defer dir.Close()
	base, process, err := inspectLinuxDNSProfile(profile, dir, candidate.include)
	if err != nil {
		if prepared == nil {
			return err
		}
		priorBase, _, priorErr := readLinuxDNSFile(dir, linuxDNSBaseFile)
		if priorErr != nil || *prepared != linuxDNSPreparation(profile, priorBase, before, candidate) {
			return errors.Join(ErrLinuxDNSConflict, err)
		}
		if restoreErr := restoreLinuxDNS(ctx, profile, dir, priorBase, before, candidate.include, restart); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return changeLinuxDNSSets(ctx, profile, candidate, true)
	}
	if prepared != nil && *prepared != linuxDNSPreparation(profile, base, before, candidate) {
		return ErrLinuxDNSConflict
	}
	if previous != nil {
		if err := verifyLinuxDNSPlanSets(ctx, profile, *previous); err != nil {
			return err
		}
	}
	if rollbackErr := setLinuxDNSIncludeAndReload(ctx, profile, dir, base, candidate.include, before, process, restart); rollbackErr != nil {
		recovery, cancel := linuxDNSRecoveryContext(ctx)
		defer cancel()
		return errors.Join(rollbackErr, restoreLinuxDNS(recovery, profile, dir, base, candidate.include, before, restart))
	}
	return changeLinuxDNSSets(ctx, profile, candidate, true)
}

// RetireLinuxDNS removes the sets of an inactive plan after the routing
// coordinator releases them. Kernel set references prevent a premature delete.
func RetireLinuxDNS(ctx context.Context, profile LinuxDNSProfile, active, retired LinuxDNSPlan) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, err := linuxDNSBefore(profile, &retired, active); err != nil {
		// Retirement is also used after rolling back a higher generation.
		if _, reverseErr := linuxDNSBefore(profile, &active, retired); reverseErr != nil {
			return err
		}
	}
	dir, err := lockLinuxDNSProfile(profile)
	if err != nil {
		return err
	}
	defer dir.Close()
	if _, _, err := inspectLinuxDNSProfile(profile, dir, active.include); err != nil {
		return err
	}
	return changeLinuxDNSSets(ctx, profile, retired, true)
}

// ObserveLinuxDNS requires the exact plan loaded by the same process on both
// sides of the native read. It reports only complete set observations.
func ObserveLinuxDNS(ctx context.Context, profile LinuxDNSProfile, plan LinuxDNSPlan, sequence uint64) ([]domain.DNSAddressSet, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if sequence == 0 || plan.table != profile.Table || plan.scope.Generation == 0 {
		return nil, ErrLinuxDNSBinding
	}
	dir, err := openLinuxDNSProfile(profile)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	base, process, err := inspectLinuxDNSProfile(profile, dir, plan.include)
	if err != nil {
		return nil, err
	}
	if err := verifyLinuxDNSAttachment(ctx, profile); err != nil {
		return nil, err
	}
	observed, err := observeLinuxDNSSets(ctx, profile, plan, sequence)
	if err != nil {
		return nil, err
	}
	nextBase, nextProcess, err := inspectLinuxDNSProfile(profile, dir, plan.include)
	if err != nil || nextProcess != process || !bytes.Equal(nextBase, base) {
		return nil, ErrLinuxDNSConflict
	}
	if err := verifyLinuxDNSAttachment(ctx, profile); err != nil {
		return nil, err
	}
	return observed, nil
}

func linuxDNSBefore(profile LinuxDNSProfile, previous *LinuxDNSPlan, candidate LinuxDNSPlan) ([]byte, error) {
	if candidate.table != profile.Table || candidate.scope.Generation == 0 ||
		len(candidate.sets) == 0 && (previous == nil || !bytes.Equal(candidate.include, LinuxDNSUnboundInclude(candidate.scope))) {
		return nil, ErrLinuxDNSBinding
	}
	if previous == nil {
		return LinuxDNSUnboundInclude(candidate.scope), nil
	}
	from, to := previous.scope, candidate.scope
	if previous.table != candidate.table || len(previous.sets) == 0 || from.Generation >= to.Generation {
		return nil, ErrLinuxDNSBinding
	}
	from.Generation = to.Generation
	if from != to {
		return nil, ErrLinuxDNSBinding
	}
	return previous.include, nil
}

func linuxDNSPreparation(profile LinuxDNSProfile, base, previous []byte, candidate LinuxDNSPlan) LinuxDNSPreparation {
	return LinuxDNSPreparation{ProfileSHA256: linuxDNSIdentity("profile", profile), BaseSHA256: linuxDNSDigest(base),
		BeforeSHA256: linuxDNSDigest(previous), CandidateSHA256: linuxDNSIdentity("plan", [2]string{linuxDNSDigest(candidate.include), linuxDNSDigest(candidate.nftBatch())})}
}

func lockLinuxDNSProfile(profile LinuxDNSProfile) (*os.File, error) {
	dir, err := openLinuxDNSProfile(profile)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func inspectLinuxDNSProfile(profile LinuxDNSProfile, dir *os.File, include []byte) ([]byte, linuxDNSProcess, error) {
	base, baseInfo, err := readLinuxDNSFile(dir, linuxDNSBaseFile)
	if err != nil {
		return nil, linuxDNSProcess{}, err
	}
	active, fragmentInfo, err := readLinuxDNSFile(dir, linuxDNSFragmentFile)
	if err != nil || !bytes.Equal(active, include) {
		return nil, linuxDNSProcess{}, ErrLinuxDNSConflict
	}
	if _, err := linuxDNSCandidate(profile, base, include); err != nil {
		return nil, linuxDNSProcess{}, err
	}
	process, err := readLinuxDNSProcess(profile, dir, baseInfo, fragmentInfo)
	return base, process, err
}

func verifyLinuxDNSPlanSets(ctx context.Context, profile LinuxDNSProfile, plan LinuxDNSPlan) error {
	if err := verifyLinuxDNSAttachment(ctx, profile); err != nil {
		return err
	}
	for _, set := range plan.sets {
		if _, _, err := readLinuxDNSNFTSet(ctx, profile, set, plan.timeout); err != nil {
			return err
		}
	}
	return nil
}

func setLinuxDNSIncludeAndReload(ctx context.Context, profile LinuxDNSProfile, dir *os.File, base, old, next []byte,
	prior linuxDNSProcess, restart LinuxDNSRestart,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := swapLinuxDNSInclude(dir, old, next); err != nil {
		return err
	}
	// Linux process start timestamps have 10ms precision. Wait through two
	// ticks to prove that the new process read this version of the include.
	delay := time.NewTimer(25 * time.Millisecond)
	defer delay.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-delay.C:
	}
	if err := restart(ctx, profile, prior.PID); err != nil {
		return err
	}
	currentBase, current, err := inspectLinuxDNSProfile(profile, dir, next)
	if err != nil || prior == current || !bytes.Equal(currentBase, base) {
		return ErrLinuxDNSConflict
	}
	return nil
}

func linuxDNSRecoveryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
}

func restoreLinuxDNS(ctx context.Context, profile LinuxDNSProfile, dir *os.File, base, previous, attempted []byte, restart LinuxDNSRestart) error {
	active, _, err := readLinuxDNSFile(dir, linuxDNSFragmentFile)
	if err != nil {
		return err
	}
	currentBase, _, err := readLinuxDNSFile(dir, linuxDNSBaseFile)
	if err != nil || !bytes.Equal(currentBase, base) {
		return ErrLinuxDNSConflict
	}
	switch {
	case bytes.Equal(active, attempted):
		process, _ := readLinuxDNSProcess(profile, dir)
		return setLinuxDNSIncludeAndReload(ctx, profile, dir, base, active, previous, process, restart)
	case bytes.Equal(active, previous):
		_, _, err := inspectLinuxDNSProfile(profile, dir, previous)
		return err
	default:
		return ErrLinuxDNSConflict
	}
}

func LinuxDnsmasqSupportsNFTSet(ctx context.Context, binary string) bool {
	output, err := runNFT(ctx, binary, nil, "--version")
	if err != nil || len(output) > 8192 {
		return false
	}
	for line := range strings.SplitSeq(string(output), "\n") {
		options, ok := strings.CutPrefix(line, "Compile time options:")
		if ok {
			return slices.Contains(strings.Fields(options), "nftset")
		}
	}
	return false
}
