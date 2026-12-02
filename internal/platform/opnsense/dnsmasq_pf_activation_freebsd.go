//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// PrepareDnsmasqPFActivation freezes the first install of a scoped resolver
// include. It only accepts empty native aliases that no active PF rule uses.
func PrepareDnsmasqPFActivation(ctx context.Context, plan DnsmasqPFPlan) (DnsmasqPFPreparation, error) {
	declared, err := readDnsmasqPFDeclarations(ctx, plan)
	if err != nil {
		return DnsmasqPFPreparation{}, err
	}
	if declared.include != nil || !dnsmasqPFAliasesDetached(plan, declared.tables, true) {
		return DnsmasqPFPreparation{}, fmt.Errorf("%w: first activation requires a vacant scoped include and detached empty aliases", ErrDnsmasqPF)
	}
	before, err := declared.readResolver(ctx, plan, false)
	if err != nil {
		return DnsmasqPFPreparation{}, err
	}
	return before, validateDnsmasqPFFragment(ctx, plan)
}

// ApplyDnsmasqPFActivation installs the frozen fragment using the native
// service script and verifies the running process. The caller supplies the
// current authorization for the exact prepared plan before mutation.
func ApplyDnsmasqPFActivation(ctx context.Context, plan DnsmasqPFPlan, expected DnsmasqPFPreparation, authorize func() error) error {
	if ctx == nil || authorize == nil {
		return ErrDnsmasqPF
	}
	return withDnsmasqPFLock(func(directory *os.File) error {
		before, err := PrepareDnsmasqPFActivation(ctx, plan)
		if err != nil || before != expected {
			return errors.Join(fmt.Errorf("%w: activation baseline changed", ErrDnsmasqPF), err)
		}
		if err := authorize(); err != nil {
			return err
		}
		if err := installDnsmasqPFInclude(directory, plan); err != nil {
			return err
		}
		activationErr := restartAndVerifyDnsmasqPF(ctx, plan, expected, true)
		if activationErr == nil {
			activationErr = authorize()
		}
		if activationErr != nil {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			return errors.Join(activationErr, restoreDnsmasqPFActivation(recovery, directory, plan, expected))
		}
		return nil
	})
}

// RestoreDnsmasqPFActivation withdraws only the exact installed include.
// Native aliases stay provisioned and their normal idle expiry still runs.
func RestoreDnsmasqPFActivation(ctx context.Context, plan DnsmasqPFPlan, expected DnsmasqPFPreparation, authorize func() error) error {
	if ctx == nil || authorize == nil || expected.BaselineSHA256 == "" || expected.CurrentIncludeSHA256 != "" ||
		expected.CandidateIncludeSHA256 != dnsmasqPFDigest(plan.fragment) {
		return ErrDnsmasqPF
	}
	return withDnsmasqPFLock(func(directory *os.File) error {
		if err := authorize(); err != nil {
			return err
		}
		return restoreDnsmasqPFActivation(ctx, directory, plan, expected)
	})
}

func restoreDnsmasqPFActivation(ctx context.Context, directory *os.File, plan DnsmasqPFPlan, expected DnsmasqPFPreparation) error {
	change, err := readDnsmasqPFDeclarations(ctx, plan)
	if err != nil {
		return err
	}
	if change.prepared.ExternalSHA256 != expected.ExternalSHA256 || !dnsmasqPFAliasesDetached(plan, change.tables, false) {
		return fmt.Errorf("%w: native declarations or alias references changed before restoration", ErrDnsmasqPF)
	}
	if change.include != nil {
		if !bytes.Equal(change.include, plan.fragment) {
			return fmt.Errorf("%w: scoped include changed before restoration", ErrDnsmasqPF)
		}
		if err := unix.Unlinkat(int(directory.Fd()), plan.file, 0); err != nil {
			return err
		}
		if err := directory.Sync(); err != nil {
			return err
		}
	}
	return restartAndVerifyDnsmasqPF(ctx, plan, expected, false)
}

func restartAndVerifyDnsmasqPF(ctx context.Context, plan DnsmasqPFPlan, expected DnsmasqPFPreparation, active bool) error {
	return restartAndVerifyDnsmasqPFWithAliases(ctx, plan, expected, active, dnsmasqPFAliasRead{})
}

func restartAndVerifyDnsmasqPFWithAliases(ctx context.Context, plan DnsmasqPFPlan, expected DnsmasqPFPreparation, active bool, mode dnsmasqPFAliasRead) error {
	// ps exposes whole seconds. Restart in the next second so the resolver
	// readback can prove it started after writing the include.
	before, err := readDnsmasqPFDeclarationsWithAliases(ctx, plan, mode)
	if err != nil {
		return err
	}
	if !dnsmasqPFActivationMatches(before, plan, expected, active) {
		return fmt.Errorf("%w: native DNS baseline changed before restart", ErrDnsmasqPF)
	}
	floor := time.Now().Truncate(time.Second).Add(time.Second)
	timer := time.NewTimer(time.Until(floor))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	previousPID, previousStart, _ := runningDnsmasqPF(ctx)
	if _, err := query(ctx, "/usr/local/etc/rc.d/dnsmasq", "restart"); err != nil {
		return fmt.Errorf("%w: native resolver restart failed: %w", ErrDnsmasqPF, err)
	}
	latest, err := readDnsmasqPFDeclarationsWithAliases(ctx, plan, mode)
	if err != nil {
		return err
	}
	if !dnsmasqPFActivationMatches(latest, plan, expected, active) {
		return fmt.Errorf("%w: active native declarations do not match the scoped change", ErrDnsmasqPF)
	}
	pid, started, err := runningDnsmasqPF(ctx)
	if err != nil || pid == previousPID && started.Equal(previousStart) || started.Before(floor) || !started.After(latest.latest) {
		return fmt.Errorf("%w: a newly started scoped resolver could not be verified", ErrDnsmasqPF)
	}
	return nil
}

func dnsmasqPFActivationMatches(native dnsmasqPFDeclarations, plan DnsmasqPFPlan, expected DnsmasqPFPreparation, active bool) bool {
	if native.prepared.ExternalSHA256 != expected.ExternalSHA256 || !native.aliasesDetached(plan, false) {
		return false
	}
	if active {
		return bytes.Equal(native.include, plan.fragment)
	}
	return native.include == nil
}

func withDnsmasqPFLock(run func(*os.File) error) error {
	path := strings.TrimSuffix(dnsmasqPFIncludes, "/")
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(fd), path)
	defer directory.Close()
	var identity unix.Stat_t
	if err := unix.Fstat(fd, &identity); err != nil || identity.Uid != 0 || identity.Mode&0022 != 0 {
		return ErrDnsmasqPF
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	return run(directory)
}

func installDnsmasqPFInclude(directory *os.File, plan DnsmasqPFPlan) error {
	temp, err := os.CreateTemp(directory.Name(), ".switchyard-dns-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(plan.fragment); err != nil {
		_ = temp.Close()
		return err
	}
	if err := errors.Join(temp.Sync(), temp.Close()); err != nil {
		return err
	}
	fd := int(directory.Fd())
	leaf := strings.TrimPrefix(temp.Name(), directory.Name()+"/")
	if err := unix.Linkat(fd, leaf, fd, plan.file, 0); err != nil {
		return err
	}
	if err := errors.Join(unix.Unlinkat(fd, leaf, 0), directory.Sync()); err != nil {
		return errors.Join(err, unix.Unlinkat(fd, plan.file, 0), directory.Sync())
	}
	return nil
}
