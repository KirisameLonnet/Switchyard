//go:build linux

package openwrt

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrFW4RoutedReadback = errors.New("OpenWrt active fw4 chains do not match the routed program")

type FW4RoutedInstallationObservation struct {
	ForwardDigest        string `json:"forwardSha256"`
	ClassifierDigest     string `json:"classifierSha256"`
	DefinitionsDigest    string `json:"definitionsSha256"`
	ForwardJumpDigest    string `json:"forwardJumpSha256"`
	ClassifierJumpDigest string `json:"classifierJumpSha256"`
}

// ObserveInstalledFW4Routed verifies the saved declaration and ordered active
// semantics through both native hooks. The caller separately proves the FIB.
func ObserveInstalledFW4Routed(ctx context.Context, p domain.OpenWrtRoutedProgram) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	fragment := compiler.RenderOpenWrtFW4Routed(p)
	if ctx == nil || len(fragment) == 0 {
		return empty, ErrFW4RoutedPlan
	}
	state, err := observeRoutedChains(ctx, p.Lease)
	if err != nil {
		return empty, err
	}
	if state.ingress != p.Ingress || state.result.DefinitionsDigest != observationDigest(fragment) ||
		!matchesFW4RoutedProgram(p, state.forward, state.classifier) {
		return empty, ErrFW4RoutedReadback
	}
	return state.result, nil
}

type routedChains struct {
	ingress             string
	forward, classifier fw4ChainDump
	result              FW4RoutedInstallationObservation
}

func observeRoutedChains(ctx context.Context, lease domain.OpenWrtForwardLease) (routedChains, error) {
	var empty routedChains
	before, err := ObserveFW4ForwardLease(ctx, lease)
	if err != nil {
		return empty, err
	}
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != before.Native.FW4GeneratedDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	classifier, err := observeFW4Classifier(ctx, before.Chain, lease.LeaseID, string(generated))
	if err != nil {
		return empty, err
	}
	read := func(name, digest string) (fw4ChainDump, string, error) {
		raw, err := readActiveFW4Chain(ctx, name)
		if err != nil || observationDigest(raw) != digest {
			return fw4ChainDump{}, "", errors.Join(ErrChanged, err)
		}
		return parseManagedFW4Chain(raw, name)
	}
	forward, forwardingDigest, err := read(before.Chain, before.ActiveChainDigest)
	if err != nil {
		return empty, err
	}
	classification, classificationDigest, err := read(before.Chain+"_cls", classifier.ActiveDigest)
	if err != nil {
		return empty, errors.Join(ErrFW4RoutedReadback, err)
	}
	after, err := ObserveFW4ForwardLease(ctx, lease)
	if err != nil || !reflect.DeepEqual(before, after) {
		return empty, errors.Join(ErrChanged, err)
	}
	latest, err := observeFW4Classifier(ctx, after.Chain, lease.LeaseID, string(generated))
	if err != nil || latest != classifier {
		return empty, errors.Join(ErrChanged, err)
	}
	return routedChains{ingress: after.Network.L3Device, forward: forward, classifier: classification,
		result: FW4RoutedInstallationObservation{ForwardDigest: forwardingDigest, ClassifierDigest: classificationDigest,
			DefinitionsDigest: after.DefinitionsDigest, ForwardJumpDigest: after.JumpDigest, ClassifierJumpDigest: classifier.JumpDigest}}, nil
}

func matchesFW4RoutedProgram(p domain.OpenWrtRoutedProgram, forward, classifier fw4ChainDump) bool {
	if len(forward.Entries) != 2+len(p.Pairs)+len(p.Sources) || len(classifier.Entries) != 2+len(p.Pairs) {
		return false
	}
	mark := fw4Meta("mark")
	// nft normalizes the AND mask to include bits already forced by the OR.
	var retainedMark any = mark
	if p.Mark != p.Mask {
		retainedMark = map[string]any{"&": []any{mark, float64(^p.Mask | p.Mark)}}
	}
	var assignedMark any = map[string]any{"|": []any{retainedMark, float64(p.Mark)}}
	var selectedMark any = map[string]any{"&": []any{mark, float64(p.Mask)}}
	if ^p.Mask == 0 {
		assignedMark = float64(p.Mark)
		selectedMark = mark
	}
	for i, pair := range p.Pairs {
		family := "ip"
		if pair.Source.Is6() {
			family = "ip6"
		}
		from := fw4Match(fw4Meta("iifname"), p.Ingress)
		source := fw4Match(fw4Payload(family, "saddr"), pair.Source.String())
		destination := fw4Match(fw4Payload(family, "daddr"), pair.Destination.String())
		classify := []map[string]any{from, source, destination,
			{"mangle": map[string]any{"key": mark, "value": assignedMark}}, {"counter": nil}, {"return": nil}}
		route := []map[string]any{from, source, destination, fw4Match(fw4Meta("oifname"), p.Egress),
			fw4Match(selectedMark, float64(p.Mark)),
			fw4Match(map[string]any{"rt": map[string]any{"key": "nexthop", "family": family}}, pair.Gateway.String()),
			{"counter": nil}, {"return": nil}}
		classified, routed := classifier.Entries[i+2].Rule, forward.Entries[i+2].Rule
		if classified.Comment != fmt.Sprintf("switchyard:%s:class:%d", p.Lease.LeaseID, i) ||
			len(classified.Expr) != len(classify) || !matchFW4Expressions(classified.Expr, classify) ||
			routed.Comment != fmt.Sprintf("switchyard:%s:route:%d", p.Lease.LeaseID, i) ||
			len(routed.Expr) != len(route) || !matchFW4Expressions(routed.Expr, route) {
			return false
		}
	}
	for i, source := range p.Sources {
		rule := forward.Entries[2+len(p.Pairs)+i].Rule
		if rule.Comment != fmt.Sprintf("switchyard:%s:unmatched:%d", p.Lease.LeaseID, i) ||
			!expectedFW4BlockExpressions(rule.Expr, p.Ingress, source) {
			return false
		}
	}
	return true
}

func fw4Match(left, right any) map[string]any {
	return map[string]any{"match": map[string]any{"op": "==", "left": left, "right": right}}
}

func fw4Meta(key string) map[string]any {
	return map[string]any{"meta": map[string]any{"key": key}}
}

func fw4Payload(family, field string) map[string]any {
	return map[string]any{"payload": map[string]any{"protocol": family, "field": field}}
}
