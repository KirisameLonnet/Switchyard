//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"time"

	"switchyard/internal/domain"
)

// ErrDNSCapacity reports that this build cannot even install the smallest
// declared resolver fragment, so no policy may be planned for it.
var ErrDNSCapacity = errors.New("OpenWrt resolver capacity could not be measured")

// maxDNSCapacityCheck bounds one measurement so node startup never stalls on a
// pathological firewall.
const maxDNSCapacityCheck = 20 * time.Second

// MeasureOpenWrtDNSCapacity installs a full-size probe of the resolver sets and
// the classification rules that reference them into a disposable table with
// `nft --check`. Neither branch mutates the running ruleset. It reports the
// largest declared size this kernel accepted, so the declaration is measured
// rather than assumed. Sizes are halved on refusal down to a floor of one
// group and one rule.
func MeasureOpenWrtDNSCapacity(ctx context.Context, nftPath string) (domain.OpenWrtDNSCapacity, error) {
	if ctx == nil || !validNativePath(nftPath) {
		return domain.OpenWrtDNSCapacity{}, ErrDNSCapacity
	}
	capacity := domain.OpenWrtDNSCapacity{Rules: domain.MaxOpenWrtDNSRules, Groups: domain.MaxOpenWrtDNSGroups}
	for capacity.Groups > 0 && capacity.Rules > 0 {
		ok, err := checkDNSCapacityProbe(ctx, nftPath, capacity)
		if err != nil {
			return domain.OpenWrtDNSCapacity{}, errors.Join(ErrDNSCapacity, err)
		}
		if ok {
			return capacity, nil
		}
		// Halve the larger dimension first: a rule may reference two sets, so
		// rules and groups are not independent.
		if capacity.Rules >= capacity.Groups*2 {
			capacity.Rules /= 2
		} else {
			capacity.Groups /= 2
		}
	}
	return domain.OpenWrtDNSCapacity{}, ErrDNSCapacity
}

// dnsCapacityProbe is one complete, self-contained ruleset of the requested
// size. Rules use a distinct mark per candidate chain so the probe exercises
// the same set lookup shape the compiler emits.
func dnsCapacityProbe(capacity domain.OpenWrtDNSCapacity) []byte {
	var out bytes.Buffer
	out.WriteString("table inet sy_probe {\n")
	// A set must be declared before the chain whose rule references it.
	for group := uint32(1); group <= capacity.Groups; group++ {
		for _, family := range []string{"ipv4_addr", "ipv6_addr"} {
			fmt.Fprintf(&out, "\tset sy_dns_%s_%d { type %s; flags timeout; timeout 120s; size 16384; }\n", family, group, family)
		}
	}
	out.WriteString("\tchain classify {\n\t\ttype filter hook prerouting priority -150; policy accept;\n")
	index := uint32(0)
	for rule := uint32(0); rule < capacity.Rules; rule++ {
		group := rule%capacity.Groups + 1
		index++
		if rule%2 == 0 {
			fmt.Fprintf(&out, "\t\tiifname \"br-lan\" ip saddr 10.0.0.%d ip daddr @sy_dns_ipv4_addr_%d meta mark set 0x%08x return\n",
				index%250+1, group, 0x01000000+index)
			continue
		}
		fmt.Fprintf(&out, "\t\tiifname \"br-lan\" ip6 saddr 2001:db8:1::%x ip6 daddr @sy_dns_ipv6_addr_%d meta mark set 0x%08x return\n",
			index%4096+1, group, 0x02000000+index)
	}
	out.WriteString("\t}\n}\n")
	return out.Bytes()
}

// checkDNSCapacityProbe runs the probe through `nft --check`, which parses and
// validates the whole batch against the live ruleset without committing it.
func checkDNSCapacityProbe(ctx context.Context, nftPath string, capacity domain.OpenWrtDNSCapacity) (bool, error) {
	check, stop := context.WithTimeout(ctx, maxDNSCapacityCheck)
	defer stop()
	cmd := exec.CommandContext(check, nftPath, "--check", "--file", "-")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(dnsCapacityProbe(capacity))
	cmd.Stdout, cmd.Stderr = &boundedObservation{}, &boundedObservation{}
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// A rejected batch is a measured limit, not an execution failure.
		return false, nil
	}
	return false, errors.Join(ErrDNSCapacity, err, check.Err())
}

// validNativePath accepts only an absolute executable path; a caller never
// supplies a name resolved through PATH.
func validNativePath(path string) bool {
	return len(path) > 1 && path[0] == '/' && len(path) <= 4096 && strconv.CanBackquote(path) && !bytes.ContainsAny([]byte(path), "\x00\n")
}
