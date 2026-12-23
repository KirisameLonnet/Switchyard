//go:build linux

package openwrt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

const snapshotChildEnv = "SWITCHYARD_TEST_SNAPSHOT_CHILD"

// The native readers use fixed root-owned paths under /etc, so the test runs in
// a private user and mount namespace with a tmpfs there.
func TestRuntimeSnapshot(t *testing.T) {
	if os.Getenv(snapshotChildEnv) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRuntimeSnapshot$", "-test.v")
		cmd.Env = append(os.Environ(), snapshotChildEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		out, err := cmd.CombinedOutput()
		if errors.Is(err, syscall.EPERM) {
			t.Skip("unprivileged user namespaces are unavailable")
		}
		t.Log(string(out))
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", "/etc", "tmpfs", 0, "mode=0755"); err != nil {
		t.Fatal(err)
	}

	lease := domain.OpenWrtForwardLease{LeaseID: "lease", NetworkInterface: "lan"}
	base := "swy_lease"
	path := func(suffix string) string { return fw4LeaseDirectory + "/" + base + suffix + ".nft" }
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/openwrt_release", "test")
	write("/etc/config/network", "network")
	write("/etc/config/firewall", "firewall")
	write(path("_defs"), "chain "+base+" { }\n")
	write(path("_forward"), `jump `+base+` comment "switchyard:lease:forward"`+"\n")
	write(path("_pre"), `jump `+base+`_cls comment "switchyard:lease:prerouting"`+"\n")

	include := func(suffix, position, chain string) string {
		return fmt.Sprintf(`%q:{".anonymous":false,".index":0,".name":%q,".type":"include","type":"nftables","path":%q,"position":%q,"chain":%q}`,
			base+suffix, base+suffix, path(suffix), position, chain)
	}
	chain := func(name, extra string) string {
		return `{"nftables":[{"metainfo":{}},{"chain":{"family":"inet","table":"fw4","name":"` + name + `"` + extra + `}}]}`
	}
	hooked := func(name, hook string, priority int, target, comment string) string {
		return fmt.Sprintf(`{"nftables":[{"metainfo":{}},{"chain":{"family":"inet","table":"fw4","name":%q,"type":"filter","hook":%q,"prio":%d}},`+
			`{"rule":{"family":"inet","table":"fw4","chain":%q,"comment":%q,"expr":[{"jump":{"target":%q}}]}}]}`, name, hook, priority, name, comment, target)
	}
	replies := map[string]string{
		`ubus call system board`:                                    `{"release":{"distribution":"OpenWrt","version":"25.12.6","revision":"r1","target":"x86/64"}}`,
		`ubus call uci changes {"config":"network"}`:                `{"changes":[]}`,
		`ubus call uci changes {"config":"firewall"}`:               `{"changes":[]}`,
		`ubus call network.interface dump`:                          `{"interface":[{"interface":"lan","l3_device":"br-lan","proto":"static","up":true,"available":true,"pending":false,"dynamic":false}]}`,
		`fw4 print`:                                                 "table inet fw4 {\n\tinclude \"" + path("_defs") + "\"\n\tchain forward {\n\t\ttype filter\n\t\tinclude \"" + path("_forward") + "\"\n\t\tcounter\n\t}\n\tchain mangle_prerouting {\n\t\tinclude \"" + path("_pre") + "\"\n\t}\n}\n",
		`nft --stateless list table inet fw4`:                       "table inet fw4 {\n}\n",
		`ubus call uci get {"config":"firewall","type":"defaults"}`: `{"values":{"d":{}}}`,
		`ubus call uci get {"config":"firewall","type":"include"}`: `{"values":{` + include("_defs", "table-pre", "") + "," +
			include("_forward", "chain-pre", "forward") + "," + include("_pre", "chain-pre", "mangle_prerouting") + `}}`,
		`nft --stateless -j list ruleset`:                          `{"nftables":[{},{}]}`,
		`nft --stateless -j list chain inet fw4 forward`:           hooked("forward", "forward", 0, base, "switchyard:lease:forward"),
		`nft --stateless -j list chain inet fw4 ` + base:           chain(base, ""),
		`nft --stateless -j list chain inet fw4 mangle_prerouting`: hooked("mangle_prerouting", "prerouting", -150, base+"_cls", "switchyard:lease:prerouting"),
		`nft --stateless -j list chain inet fw4 ` + base + `_cls`:  chain(base+"_cls", ""),
	}

	var calls []string
	var hook func(string)
	original := nativeExec
	t.Cleanup(func() { nativeExec = original })
	nativeExec = func(_ context.Context, name string, args ...string) ([]byte, error) {
		key := strings.Join(append([]string{filepath.Base(name)}, args...), " ")
		calls = append(calls, key)
		if hook != nil {
			hook(key)
		}
		reply, found := replies[key]
		if !found {
			return nil, ErrObservation
		}
		return []byte(reply), nil
	}
	count := func(key string) int {
		return len(slices.DeleteFunc(slices.Clone(calls), func(c string) bool { return c != key }))
	}
	// The fw4 reads made by one policy observation: the installed chains, then
	// the lease reads bracketing the routing evidence.
	steps := func(ctx context.Context) error {
		if _, err := observeRoutedChains(ctx, lease); err != nil {
			return err
		}
		for range 2 {
			if _, err := ObserveFW4ForwardLease(ctx, lease); err != nil {
				return err
			}
		}
		return nil
	}

	if err := steps(t.Context()); err != nil {
		t.Fatal(err)
	}
	unshared := len(calls)
	calls = nil
	if err := observeBetweenSnapshots(t.Context(), lease, steps); err != nil {
		t.Fatal(err)
	}
	t.Logf("native commands: unshared=%d shared=%d", unshared, len(calls))
	if len(calls) > 2*len(replies) || count("fw4 print") != 2 || count("nft --stateless -j list ruleset") != 2 ||
		count("nft --stateless list table inet fw4") != 2 {
		t.Fatalf("%d commands: %q", len(calls), calls)
	}

	// A change made while the intermediate steps run must be found by the
	// closing read, whichever command or file carries it.
	for key, changed := range map[string]string{
		`nft --stateless list table inet fw4`:                     "table inet fw4 {\n\tchain other { }\n}\n",
		`ubus call network.interface dump`:                        strings.Replace(replies[`ubus call network.interface dump`], "br-lan", "br-other", 1),
		`nft --stateless -j list chain inet fw4 ` + base + `_cls`: chain(base+"_cls", `,"handle":9`),
		"/etc/config/firewall":                                    "firewall changed",
		path("_pre"):                                              `jump ` + base + `_cls comment "switchyard:lease:prerouting"` + "\n\n",
	} {
		saved := replies[key]
		if strings.HasPrefix(key, "/") {
			raw, err := os.ReadFile(key)
			if err != nil {
				t.Fatal(err)
			}
			saved = string(raw)
		}
		err := observeBetweenSnapshots(t.Context(), lease, func(context.Context) error {
			if strings.HasPrefix(key, "/") {
				write(key, changed)
			} else {
				replies[key] = changed
			}
			return nil
		})
		if !IsObservationRace(err) {
			t.Fatalf("change of %s not detected: %v", key, err)
		}
		if strings.HasPrefix(key, "/") {
			write(key, saved)
		} else {
			replies[key] = saved
		}
	}

	// Drift appearing mid-observation is reported by the closing read as drift,
	// not as a race that would earn a retry or grace.
	attempts := 0
	err := retryObservation(t.Context(), func() error {
		attempts++
		return observeBetweenSnapshots(t.Context(), lease, func(context.Context) error {
			replies[`nft --stateless -j list ruleset`] = `{"nftables":[{},{"flowtable":{}}]}`
			return nil
		})
	})
	if attempts != 1 || !errors.Is(err, ErrFW4FlowOffload) || IsObservationRace(err) {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
	replies[`nft --stateless -j list ruleset`] = `{"nftables":[{},{}]}`

	// A single concurrent change is absorbed by the bounded retry.
	for _, persistent := range []bool{false, true} {
		attempts = 0
		err = retryObservation(t.Context(), func() error {
			attempts++
			return observeBetweenSnapshots(t.Context(), lease, func(context.Context) error {
				if attempts == 1 || persistent {
					write("/etc/config/firewall", fmt.Sprintf("firewall %t %d", persistent, attempts))
				}
				return nil
			})
		})
		if attempts != 2 || persistent != IsObservationRace(err) || !persistent && err != nil {
			t.Fatalf("persistent=%t attempts=%d err=%v", persistent, attempts, err)
		}
	}
}
