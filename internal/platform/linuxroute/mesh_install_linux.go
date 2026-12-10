//go:build linux

package linuxroute

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/shadowmode"
)

type MeshLeasePath struct {
	Destination netip.Prefix `json:"destination"`
	Gateway     netip.Addr   `json:"gateway,omitzero"`
	Interface   string       `json:"interface"`
}

type MeshLeaseProgram struct {
	Slot   domain.LinuxMeshSlot `json:"slot"`
	Family string               `json:"family"`
	Paths  []MeshLeasePath      `json:"paths"`
}

// MeshLeasePrograms derives native resources only from the routes the
// reviewed staged artifact actually marked for its explicitly owned pool.
func MeshLeasePrograms(program domain.LinuxRoutedProgram, slots []domain.LinuxMeshSlot, pool domain.LinuxMeshPool) ([]MeshLeaseProgram, error) {
	if !pool.Valid() || len(slots) == 0 || len(slots) > int(pool.Slots) {
		return nil, ErrMeshLease
	}
	var result []MeshLeaseProgram
	for _, slot := range slots {
		if !pool.Owns(slot) || slices.ContainsFunc(result, func(prior MeshLeaseProgram) bool { return prior.Slot == slot }) {
			return nil, ErrMeshLease
		}
		local := MeshLeaseProgram{Slot: slot}
		for _, route := range program.Routes {
			if !route.MeshOwned || route.Table != slot.Table {
				continue
			}
			bits := route.Destination.BitLen()
			family := "ipv4"
			if bits == 128 {
				family = "ipv6"
			}
			if route.Mask != slot.Mask || route.Mark != slot.Mark || route.LookupPriority != slot.LookupPriority ||
				route.TerminalPriority != slot.TerminalPriority || bits == 0 || !route.Destination.IsGlobalUnicast() ||
				route.Destination != route.LastDestination() || !route.Destination.IsValid() || route.Egress == "" ||
				route.Gateway.IsValid() && route.Gateway.BitLen() != bits || local.Family != "" && local.Family != family {
				return nil, ErrMeshLease
			}
			local.Family = family
			path := MeshLeasePath{Destination: netip.PrefixFrom(route.Destination, bits), Gateway: route.Gateway, Interface: route.Egress}
			if !slices.Contains(local.Paths, path) {
				if slices.ContainsFunc(local.Paths, func(other MeshLeasePath) bool { return other.Destination == path.Destination }) {
					return nil, ErrMeshLease
				}
				local.Paths = append(local.Paths, path)
			}
		}
		if len(local.Paths) == 0 {
			return nil, ErrMeshLease
		}
		slices.SortFunc(local.Paths, func(a, b MeshLeasePath) int { return a.Destination.Addr().Compare(b.Destination.Addr()) })
		result = append(result, local)
	}
	return result, nil
}

type meshNativeCommand struct {
	family string
	args   []string
}

func meshNativeArgs(program MeshLeaseProgram, path *MeshLeasePath, terminal bool) meshNativeCommand {
	family := "-4"
	if program.Family == "ipv6" {
		family = "-6"
	}
	protocol := strconv.FormatUint(uint64(domain.LinuxMeshRouteProtocol), 10)
	table := strconv.FormatUint(uint64(program.Slot.Table), 10)
	if path != nil {
		args := []string{"route", path.Destination.String(), "table", table, "proto", protocol, "dev", path.Interface}
		if path.Gateway.IsValid() {
			args = append(args, "via", path.Gateway.String())
		}
		return meshNativeCommand{family: family, args: args}
	}
	priority, action := program.Slot.LookupPriority, []string{"lookup", table}
	if terminal {
		priority, action = program.Slot.TerminalPriority, []string{"unreachable"}
	}
	args := []string{"rule", "priority", strconv.FormatUint(uint64(priority), 10),
		"fwmark", fmt.Sprintf("0x%x/0x%x", program.Slot.Mark, program.Slot.Mask), "protocol", protocol}
	return meshNativeCommand{family: family, args: append(args, action...)}
}

// InstallOwnedMeshEgress uses exclusive adds after obtaining a durable intent
// under the caller's journal lock. It preserves any previously confirmed or
// unrelated native state. The mark is unused until later guard and activation.
func InstallOwnedMeshEgress(ctx context.Context, device, inode uint64, program domain.LinuxRoutedProgram, slots []domain.LinuxMeshSlot,
	pool domain.LinuxMeshPool, owned bool, record func() error, authorize func(context.Context) error,
) error {
	if ctx == nil || record == nil || authorize == nil {
		return ErrMeshLease
	}
	if err := shadowmode.Write(); err != nil {
		return errors.Join(ErrMeshLease, err)
	}
	desired, err := MeshLeasePrograms(program, slots, pool)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return ErrScope
	}
	var missing []meshNativeCommand
	err = inventory.ObserveStableLocalRouting(ctx, func() error {
		var err error
		missing, err = inspectOwnedMeshSlots(ctx, desired, owned)
		return err
	})
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		return nil
	}
	if err := authorize(ctx); err != nil {
		return err
	}
	if err := record(); err != nil {
		return err
	}
	applied := make([]meshNativeCommand, 0, len(missing))
	for _, command := range missing {
		err = authorize(ctx)
		if err == nil {
			err = executeMeshIP(ctx, command, "add")
		}
		if err != nil {
			return rollbackMeshAdds(ctx, applied, err)
		}
		applied = append(applied, command)
	}
	err = inventory.ObserveStableLocalRouting(ctx, func() error {
		pending, err := inspectOwnedMeshSlots(ctx, desired, true)
		if err != nil || len(pending) != 0 {
			return ErrMeshLease
		}
		return nil
	})
	if err != nil {
		return rollbackMeshAdds(ctx, applied, err)
	}
	return nil
}

func rollbackMeshAdds(ctx context.Context, applied []meshNativeCommand, cause error) error {
	rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	for i := len(applied) - 1; i >= 0; i-- {
		cause = errors.Join(cause, executeMeshIP(rollback, applied[i], "del"))
	}
	return cause
}

func inspectOwnedMeshSlots(ctx context.Context, desired []MeshLeaseProgram, owned bool) ([]meshNativeCommand, error) {
	return inspectMeshSlots(ctx, desired, owned, false)
}

// RetireOwnedMeshEgress deletes the exact previously installed resources.
// The caller must have durably replaced the classifier and verified the
// owner journal. A retry accepts resources already removed by this attempt.
func RetireOwnedMeshEgress(ctx context.Context, device, inode uint64, program domain.LinuxRoutedProgram, slots []domain.LinuxMeshSlot,
	pool domain.LinuxMeshPool, authorize func(context.Context) error,
) error {
	if ctx == nil || authorize == nil {
		return ErrMeshLease
	}
	if err := shadowmode.Write(); err != nil {
		return errors.Join(ErrMeshLease, err)
	}
	retired, err := MeshLeasePrograms(program, slots, pool)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return ErrScope
	}
	var present []meshNativeCommand
	if err := inventory.ObserveStableLocalRouting(ctx, func() error {
		present, err = inspectMeshSlots(ctx, retired, true, true)
		return err
	}); err != nil {
		return err
	}
	// Stop lookups before deleting their routes. Keep the terminal rule
	// until last so residual marks cannot fall through the old table.
	for _, command := range slices.Backward(present) {
		if err := authorize(ctx); err != nil {
			return err
		}
		if err := executeMeshIP(ctx, command, "del"); err != nil {
			return err
		}
	}
	return inventory.ObserveStableLocalRouting(ctx, func() error {
		residual, err := inspectMeshSlots(ctx, retired, true, true)
		if err != nil || len(residual) != 0 {
			return ErrMeshLease
		}
		return nil
	})
}

func VerifyRetiredMeshEgress(ctx context.Context, device, inode uint64, program domain.LinuxRoutedProgram, slots []domain.LinuxMeshSlot,
	pool domain.LinuxMeshPool,
) error {
	retired, err := MeshLeasePrograms(program, slots, pool)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return ErrScope
	}
	return inventory.ObserveStableLocalRouting(ctx, func() error {
		present, err := inspectMeshSlots(ctx, retired, true, true)
		if err != nil || len(present) != 0 {
			return ErrMeshLease
		}
		return nil
	})
}

func inspectMeshSlots(ctx context.Context, desired []MeshLeaseProgram, owned, retire bool) ([]meshNativeCommand, error) {
	rules, err := inventory.ObserveLocalRules(ctx)
	if err != nil {
		return nil, ErrMeshLease
	}
	routes, err := inventory.ObserveLocalRoutes(ctx)
	if err != nil {
		return nil, ErrMeshLease
	}
	var commands []meshNativeCommand
	for _, plan := range desired {
		lookup, terminal, err := inspectMeshRules(rules.Rules, plan, owned)
		if err != nil {
			return nil, err
		}
		present, err := inspectMeshRoutes(routes.Routes, plan, owned, retire)
		if err != nil {
			return nil, err
		}
		if terminal == retire {
			commands = append(commands, meshNativeArgs(plan, nil, true))
		}
		for i, path := range plan.Paths {
			if present[i] == retire {
				commands = append(commands, meshNativeArgs(plan, &path, false))
			}
		}
		if lookup == retire {
			commands = append(commands, meshNativeArgs(plan, nil, false))
		}
	}
	return commands, nil
}

func inspectMeshRules(rules []inventory.LinuxRuleObservation, desired MeshLeaseProgram, owned bool) (bool, bool, error) {
	var lookup, terminal bool
	slot := desired.Slot
	for _, rule := range rules {
		switch {
		case rule.Priority != nil && rule.Family == desired.Family &&
			(*rule.Priority == slot.LookupPriority || *rule.Priority == slot.TerminalPriority):
			if !owned || rule.Unsupported || rule.Protocol == nil || *rule.Protocol != domain.LinuxMeshRouteProtocol ||
				rule.Selector != "mark" || rule.MarkMask == nil || rule.MarkValue == nil || *rule.MarkMask != slot.Mask || *rule.MarkValue != slot.Mark {
				return false, false, ErrMeshLease
			}
			if *rule.Priority == slot.LookupPriority && !lookup && rule.Action == "lookup" && rule.Table != nil && *rule.Table == slot.Table {
				lookup = true
			} else if *rule.Priority == slot.TerminalPriority && !terminal && rule.Action == "unreachable" {
				terminal = true
			} else {
				return false, false, ErrMeshLease
			}
		case rule.Table != nil && *rule.Table == slot.Table:
			return false, false, ErrMeshLease
		case rule.MarkMask != nil && rule.MarkValue != nil && (slot.Mark^*rule.MarkValue)&slot.Mask&*rule.MarkMask == 0:
			return false, false, ErrMeshLease
		}
	}
	return lookup, terminal, nil
}

func inspectMeshRoutes(routes []inventory.LocalRoute, desired MeshLeaseProgram, owned, retire bool) ([]bool, error) {
	present := make([]bool, len(desired.Paths))
	indices := make(map[int]int, len(desired.Paths))
	if !retire {
		for i, path := range desired.Paths {
			iface, err := net.InterfaceByName(path.Interface)
			if err != nil || iface.Flags&net.FlagUp == 0 {
				return nil, ErrMeshLease
			}
			indices[i] = iface.Index
		}
	}
	for _, route := range routes {
		if route.Table != desired.Slot.Table {
			continue
		}
		if !owned || route.Family != desired.Family || route.Protocol != domain.LinuxMeshRouteProtocol ||
			route.Type != unix.RTN_UNICAST || route.Unsupported {
			return nil, ErrMeshLease
		}
		index := slices.IndexFunc(desired.Paths, func(path MeshLeasePath) bool {
			return path.Destination == route.Destination && path.Gateway == route.Gateway
		})
		if index < 0 || present[index] {
			return nil, ErrMeshLease
		}
		if retire {
			iface, err := net.InterfaceByName(desired.Paths[index].Interface)
			if err != nil {
				return nil, ErrMeshLease
			}
			indices[index] = iface.Index
		}
		if indices[index] != int(route.OutputIfIndex) {
			return nil, ErrMeshLease
		}
		present[index] = true
	}
	return present, nil
}

func executeMeshIP(ctx context.Context, command meshNativeCommand, action string) error {
	for _, path := range []string{"/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			continue
		}
		args := append([]string{command.family, command.args[0], action}, command.args[1:]...)
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		if cmd.Run() != nil {
			return ErrMeshLease
		}
		return nil
	}
	return ErrMeshLease
}
