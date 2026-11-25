//go:build linux

package linuxroute

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

type RoutedObservation struct {
	PairCount int    `json:"pairCount"`
	Digest    string `json:"observationSha256"`
}

var ErrReturnPath = errors.New("directly attached return path could not be verified")

type routedPairState struct {
	Ingress inventory.LocalInterfaceObservation
	Egress  inventory.LocalInterfaceObservation
	Forward inventory.LocalRoute
	Return  inventory.LocalRoute
}

// InspectProgram measures each admitted packet pair. The supported return
// lease is the directly attached ingress path in an explicitly named table.
func InspectProgram(ctx context.Context, program domain.LinuxRoutedProgram, device, inode uint64, returnTable uint32) (RoutedObservation, error) {
	var empty RoutedObservation
	if ctx == nil || returnTable == 0 || returnTable == unix.RT_TABLE_LOCAL {
		return empty, ErrScope
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !routeNamespaceMatches(device, inode) {
		return empty, ErrScope
	}
	before, rules, err := inspectProgramSnapshot(ctx, program, returnTable)
	if err != nil {
		return empty, err
	}
	after, fresh, err := inspectProgramSnapshot(ctx, program, returnTable)
	if err != nil || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(rules, fresh) {
		return empty, ErrDrift
	}
	witness, err := json.Marshal(struct {
		Pairs []routedPairState
		Rules []inventory.LinuxRuleObservation
	}{Pairs: after, Rules: fresh})
	if err != nil {
		return empty, ErrDrift
	}
	digest := sha256.Sum256(witness)
	return RoutedObservation{PairCount: len(after), Digest: hex.EncodeToString(digest[:])}, nil
}

func inspectProgramSnapshot(ctx context.Context, program domain.LinuxRoutedProgram, returnTable uint32,
) ([]routedPairState, []inventory.LinuxRuleObservation, error) {
	interfaces, err := inventory.ObserveLocalInterfaces(ctx)
	if err != nil {
		return nil, nil, ErrScope
	}
	byName := make(map[string]inventory.LocalInterfaceObservation, len(interfaces))
	for _, iface := range interfaces {
		byName[iface.Name] = iface
	}
	rules, err := inventory.ObserveLocalRules(ctx)
	if err != nil {
		return nil, nil, ErrGuard
	}
	for _, source := range program.ManagedSources {
		if !byName[source.Interface].AdminUp {
			return nil, nil, ErrScope
		}
	}
	results := make([]routedPairState, 0, len(program.Routes))
	for _, selection := range program.Routes {
		ingress, egress := byName[selection.Ingress], byName[selection.Egress]
		if !ingress.AdminUp || !egress.AdminUp || !ingress.RunningFlag || !egress.RunningFlag ||
			ingress.IfIndex == egress.IfIndex || ingress.MTU < int(selection.MaxPacketBytes) || egress.MTU < int(selection.MaxPacketBytes) {
			return nil, nil, ErrScope
		}
		lease := Lease{Mark: selection.Mark, Mask: selection.Mask, Table: selection.Table,
			LookupPriority: selection.LookupPriority, TerminalPriority: selection.TerminalPriority}
		family := "ipv4"
		if selection.Source.Is6() {
			family = "ipv6"
		}
		if !checkRules(rules.Rules, lease, family) {
			return nil, nil, ErrGuard
		}
		if selection.Transport != nil && !returnRulesIndependentOfTransport(rules.Rules, family) {
			return nil, nil, ErrReturnPath
		}
		packet := Packet{Source: selection.Source, Destination: selection.Destination, Gateway: selection.Gateway}
		forward, ok := queryBIRDDefault(ctx, lease, packet, uint32(ingress.IfIndex), uint32(egress.IfIndex))
		if !ok {
			return nil, nil, ErrPath
		}
		back, err := inventory.QueryLocalFIB(ctx, inventory.LocalFIBQuery{
			Source: selection.Destination, Destination: selection.Source, IngressIfIndex: uint32(egress.IfIndex),
			ExpectedIfIndex: uint32(ingress.IfIndex), ExpectedTable: returnTable,
		})
		if err != nil || back.Status != inventory.LocalFIBMatch || back.Route.Gateway.IsValid() ||
			back.Route.Destination.Bits() <= 0 || !back.Route.Destination.Contains(selection.Source) {
			return nil, nil, ErrReturnPath
		}
		results = append(results, routedPairState{Ingress: ingress, Egress: egress, Forward: forward, Return: back.Route})
	}
	return results, rules.Rules, nil
}

func returnRulesIndependentOfTransport(rules []inventory.LinuxRuleObservation, family string) bool {
	for _, rule := range rules {
		if rule.Family != family {
			continue
		}
		if rule.Selector == "any" && rule.Action == "lookup" && rule.Table != nil && *rule.Table == unix.RT_TABLE_LOCAL &&
			rule.Priority == nil && slices.Equal(rule.Diagnostics, []string{"missing-priority"}) {
			continue
		}
		if rule.Unsupported || rule.Selector != "any" && rule.Selector != "mark" {
			return false
		}
	}
	return true
}
