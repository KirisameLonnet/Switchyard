//go:build linux

package linuxnft

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"runtime"

	"switchyard/internal/domain"
)

// PrepareRoutedTransition derives the temporary forwarding guard from the
// proven installed chain and the new program. During the transition only
// packets allowed by both guards may leave a managed ingress.
func PrepareRoutedTransition(ctx context.Context, nftPath, tenant string, lease RoutedLease,
	target domain.LinuxRoutedProgram,
) (domain.LinuxRoutedProgram, error) {
	var empty domain.LinuxRoutedProgram
	preparation, err := PrepareRouted(ctx, nftPath, tenant, lease, target)
	if err != nil {
		return empty, err
	}
	attachments, err := routedAttachments(nftPath, tenant, lease, target)
	if err != nil {
		return empty, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Forwarding); err != nil {
		return empty, err
	}
	raw, err := listRoutedChain(ctx, nftPath, lease.Forwarding)
	if err != nil || routedChainDigest(raw) != preparation.Forwarding {
		return empty, ErrDrift
	}
	if err := ConfirmRoutedGeneration(ctx, lease, preparation.Generation); err != nil {
		return empty, err
	}
	return intersectRoutedGuards(target, attachments[1], raw)
}

type nativeSourceKey struct {
	iface string
	addr  netip.Addr
}

func intersectRoutedGuards(target domain.LinuxRoutedProgram, guard routedAttachment, raw []byte) (domain.LinuxRoutedProgram, error) {
	var empty domain.LinuxRoutedProgram
	if !target.GuardNextHop {
		return empty, ErrRoutedProgram
	}
	old, err := readRoutedRules(raw)
	if err != nil {
		return empty, err
	}
	desired, err := renderedRoutedRules(guard.batch)
	if err != nil || len(desired) != len(target.Routes)+len(target.ManagedSources) {
		return empty, ErrRoutedProgram
	}
	program := target
	program.Routes = make([]domain.LinuxRouteSelection, 0, len(target.Routes))
	program.ManagedSources = append([]domain.LinuxForwardBlock{}, target.ManagedSources...)
	managed := make(map[nativeSourceKey]bool, len(program.ManagedSources))
	for _, src := range program.ManagedSources {
		managed[nativeSourceKey{src.Interface, src.Source.Addr()}] = true
	}
	previous := make(map[string]uint32, len(old))
	protected := 0
	for _, rule := range old {
		if rule.Family != "inet" || rule.Table != guard.lease.Table || rule.Chain != guard.lease.Chain || rule.Comment != "" {
			return empty, ErrDrift
		}
		if source, ok := managedRoutedDrop(rule.Expr); ok {
			protected++
			if !managed[source] {
				program.ManagedSources = append(program.ManagedSources, domain.LinuxForwardBlock{
					SubjectID: fmt.Sprintf("retiring-%d", len(program.ManagedSources)),
					Interface: source.iface, Source: netip.PrefixFrom(source.addr, source.addr.BitLen()),
				})
				managed[source] = true
			}
			continue
		}
		key, length, ok := routedPassKey(rule.Expr)
		if !ok || previous[key] != 0 {
			return empty, ErrDrift
		}
		previous[key] = length
	}
	if protected == 0 {
		return empty, ErrDrift
	}
	for index, route := range target.Routes {
		key, length, ok := routedPassKey(desired[index].Expr)
		if !ok || length != route.MaxPacketBytes {
			return empty, ErrRoutedProgram
		}
		if oldLength := previous[key]; oldLength != 0 {
			route.MaxPacketBytes = min(length, oldLength)
			program.Routes = append(program.Routes, route)
		}
	}
	return program, nil
}

func managedRoutedDrop(expr []map[string]any) (nativeSourceKey, bool) {
	var empty nativeSourceKey
	if len(expr) != 3 || !reflect.DeepEqual(expr[2], map[string]any{"drop": nil}) {
		return empty, false
	}
	normalizeRouteRule(expr)
	interfaceMatch, _ := expr[0]["match"].(map[string]any)
	iface, _ := interfaceMatch["right"].(string)
	addressMatch, _ := expr[1]["match"].(map[string]any)
	address, _ := addressMatch["right"].(string)
	ip, err := netip.ParseAddr(address)
	if err != nil || !validInterface(iface) || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
		return empty, false
	}
	family := "ip"
	if ip.Is6() {
		family = "ip6"
	}
	expected := []map[string]any{
		nftEquality(map[string]any{"meta": map[string]any{"key": "iifname"}}, iface),
		nftEquality(map[string]any{"payload": map[string]any{"protocol": family, "field": "saddr"}}, ip.String()),
		{"drop": nil},
	}
	return nativeSourceKey{iface, ip}, reflect.DeepEqual(expr, expected)
}

func nftEquality(left map[string]any, right any) map[string]any {
	return map[string]any{"match": map[string]any{"op": "==", "left": left, "right": right}}
}

func routedPassKey(expr []map[string]any) (string, uint32, bool) {
	// An installable scoped pass includes both the selected output interface
	// and gateway. Only the upper length bound may vary for a shared match.
	if (len(expr) != 8 && len(expr) != 9) || !reflect.DeepEqual(expr[len(expr)-1], map[string]any{"return": nil}) {
		return "", 0, false
	}
	normalizeRouteRule(expr)
	lengthMatch, _ := expr[3]["match"].(map[string]any)
	length, numeric := lengthMatch["right"].(float64)
	if !numeric || length == 0 || length > 65535 || length != math.Trunc(length) ||
		!reflect.DeepEqual(expr[3], map[string]any{"match": map[string]any{
			"op": "<=", "left": map[string]any{"meta": map[string]any{"key": "length"}}, "right": length,
		}}) {
		return "", 0, false
	}
	combined := append([]map[string]any{}, expr[:3]...)
	combined = append(combined, expr[4:]...)
	encoded, err := json.Marshal(combined)
	return string(encoded), uint32(length), err == nil
}
