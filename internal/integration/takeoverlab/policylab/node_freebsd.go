//go:build freebsd

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

// The OPNsense node is driven through the production platform adapter: native
// action install, lease registration, preparation, the protect and activate
// writes through configd and policy_filter.php, the config sync and the native
// filter reload. Only the agent's journal, permit and recovery-watch layers are
// left out; the harness holds the node lock itself.

func runNodeCommand(command string, f map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	sizes, err := parseSizes(f)
	if err != nil {
		return err
	}
	source := f["opnsense-source"]
	switch command {
	case "opn-setup":
		if err := opnsense.InstallNativeActions(ctx); err != nil {
			return err
		}
		program, err := opnsenseProgram("a", sizes, source)
		if err != nil {
			return err
		}
		return opnsense.RegisterPolicyLease(ctx, program)
	case "opn-install":
		return opnInstall(ctx, defaultFlag(f, "version", "a"), sizes, source)
	case "opn-replace-loop":
		count, pause := 10, 0
		fmt.Sscanf(defaultFlag(f, "count", "10"), "%d", &count)
		fmt.Sscanf(defaultFlag(f, "pause-s", "0"), "%d", &pause)
		for i := 0; i < count; i++ {
			for _, v := range []string{"b", "a"} {
				start := time.Now()
				if err := opnInstall(ctx, v, sizes, source); err != nil {
					return fmt.Errorf("round %d to %s: %w", i, v, err)
				}
				fmt.Printf("round %d -> %s start=%d.%03d took %s\n", i, v, start.Unix(), start.Nanosecond()/1e6, time.Since(start).Round(time.Millisecond))
			}
			time.Sleep(time.Duration(pause) * time.Second)
		}
		fmt.Println("LOOP_OK")
		return nil
	case "opn-rollback":
		count, pause := 1, 0
		fmt.Sscanf(defaultFlag(f, "count", "1"), "%d", &count)
		fmt.Sscanf(defaultFlag(f, "pause-s", "0"), "%d", &pause)
		for i := 0; i < count; i++ {
			start := time.Now()
			if err := opnRollback(ctx, defaultFlag(f, "version", "b"), sizes, source); err != nil {
				return fmt.Errorf("rollback round %d: %w", i, err)
			}
			fmt.Printf("rollback %d start=%d.%03d took %s\n", i, start.Unix(), start.Nanosecond()/1e6, time.Since(start).Round(time.Millisecond))
			time.Sleep(time.Duration(pause) * time.Second)
		}
		fmt.Println("LOOP_OK")
		return nil
	case "opn-report":
		return opnReport()
	}
	return errors.New("unknown command " + command)
}

func opnLock() (*os.File, error) {
	lock, err := os.OpenFile("/var/run/swy-prefix-lab.lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

// opnInstall performs the agent's install sequence for one list version.
func opnInstall(ctx context.Context, version string, sizes listSizes, source string) error {
	lock, err := opnLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	_, err = opnApply(ctx, lock, version, sizes, source)
	return err
}

func opnApply(ctx context.Context, lock *os.File, version string, sizes listSizes, source string) (domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	program, err := opnsenseProgram(version, sizes, source)
	if err != nil {
		return empty, err
	}
	prep, err := opnsense.PreparePolicy(ctx, program)
	if err != nil {
		return empty, fmt.Errorf("prepare: %w", err)
	}
	ok := func() error { return ctx.Err() }
	fail := func(stage string, err error) (domain.OPNsensePolicyPreparation, error) {
		// The agent restores the preparation when an install step fails.
		return empty, errors.Join(fmt.Errorf("%s: %w", stage, err), opnsense.RestorePolicy(ctx, lock, prep))
	}
	if err := opnsense.WritePolicy(ctx, lock, prep, true, ok); err != nil {
		return fail("protect", err)
	}
	if !opnsense.TableOnlyUpdate(prep) {
		if err := opnsense.KillPolicyStates(ctx, prep.Program); err != nil {
			return fail("kill states", err)
		}
	}
	if err := opnsense.WritePolicy(ctx, lock, prep, false, ok); err != nil {
		return fail("activate", err)
	}
	if _, err := opnsense.ObservePolicy(ctx, prep); err != nil {
		return fail("observe", err)
	}
	return prep, nil
}

// opnRollback installs a version and then restores the preparation, as the
// agent does when a later step fails and when a one-click rollback runs.
func opnRollback(ctx context.Context, version string, sizes listSizes, source string) error {
	lock, err := opnLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	prep, err := opnApply(ctx, lock, version, sizes, source)
	if err != nil {
		return err
	}
	fmt.Printf("tableOnly=%v\n", opnsense.TableOnlyUpdate(prep))
	time.Sleep(time.Second)
	return opnsense.RestorePolicy(ctx, lock, prep)
}

func opnReport() error {
	out, err := exec.Command("/sbin/pfctl", "-sT").Output()
	if err != nil {
		return err
	}
	owned, members := 0, 0
	for _, t := range strings.Fields(string(out)) {
		if !strings.HasPrefix(t, "sy_pt_") {
			continue
		}
		owned++
		shown, err := exec.Command("/sbin/pfctl", "-t", t, "-T", "show").Output()
		if err != nil {
			return err
		}
		n := len(strings.Fields(string(shown)))
		members += n
		fmt.Printf("table %s %d\n", t, n)
	}
	rules, _ := exec.Command("/sbin/pfctl", "-sr").Output()
	fmt.Printf("pf-tables-owned %d\npf-table-members %d\npf-rules-total %d\npf-rules-owned %d\n", owned, members,
		len(strings.Split(strings.TrimSpace(string(rules)), "\n")), strings.Count(string(rules), "sy_pt_"))
	return nil
}
