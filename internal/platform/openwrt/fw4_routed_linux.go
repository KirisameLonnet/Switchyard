//go:build linux

package openwrt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrFW4RoutedAttachment = errors.New("OpenWrt fw4 routed lease has no exact prerouting attachment")
var ErrFW4RoutedPlan = errors.New("OpenWrt routed candidate requires a scoped source set and exact verified packet pairs")

type FW4RoutedCandidate struct {
	Lease      RoutedLease    `json:"lease"`
	PathDigest string         `json:"pathSha256"`
	Sources    []netip.Prefix `json:"sources"`
}

type FW4RoutedPreparation struct {
	SchemaVersion              string                      `json:"schemaVersion"`
	Program                    domain.OpenWrtRoutedProgram `json:"program"`
	PathDigest                 string                      `json:"pathSha256"`
	ReplyDigest                string                      `json:"replySha256,omitempty"`
	ClassifierJumpDigest       string                      `json:"classifierJumpSha256"`
	ActiveClassifierDigest     string                      `json:"activeClassifierSha256"`
	CandidateDefinitionsDigest string                      `json:"candidateDefinitionsSha256"`
	CandidateFW4Digest         string                      `json:"candidateFW4Sha256"`
}

// PrepareFW4Routed checks both leased hooks and syntax against the current
// vendor ruleset without applying it. The static path digest must still match
// the exact native declarations and kernel selection.
func PrepareFW4Routed(ctx context.Context, candidate FW4RoutedCandidate) (FW4RoutedPreparation, error) {
	var empty FW4RoutedPreparation
	lease := candidate.Lease
	p := domain.OpenWrtRoutedProgram{SchemaVersion: domain.OpenWrtRoutedProgramVersion, Lease: lease.Forward,
		Ingress: lease.Native.Ingress, Egress: lease.Native.Egress, Mark: lease.Native.Mark, Mask: lease.Native.Mask, Sources: slices.Clone(candidate.Sources)}
	for _, packet := range lease.Native.Packets {
		if packet.DestinationLast.IsValid() {
			return empty, ErrFW4RoutedPlan
		}
		p.Pairs = append(p.Pairs, domain.OpenWrtRoutedPair{Source: packet.Source, Destination: packet.Destination, Gateway: packet.Gateway})
	}
	slices.SortFunc(p.Pairs, func(a, b domain.OpenWrtRoutedPair) int { return a.Source.Compare(b.Source) })
	fragment := compiler.RenderOpenWrtFW4Routed(p)
	if len(fragment) == 0 {
		return empty, ErrFW4RoutedPlan
	}
	before, err := ObserveRoutedLease(ctx, lease)
	if err != nil || before.PathDigest != candidate.PathDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != before.Forward.Native.FW4GeneratedDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	classifier, err := observeFW4Classifier(ctx, before.Forward.Chain, lease.Forward.LeaseID, string(generated))
	if err != nil {
		return empty, err
	}
	ruleset, ok := substituteFW4Definitions(generated, fragment, before.Forward.Chain)
	if !ok {
		return empty, fmt.Errorf("%w: definitions include", ErrFW4RoutedAttachment)
	}
	if err := checkFW4Candidate(ctx, ruleset); err != nil {
		return empty, err
	}
	after, err := ObserveRoutedLease(ctx, lease)
	if err != nil || !reflect.DeepEqual(before, after) {
		return empty, errors.Join(ErrChanged, err)
	}
	latestClassifier, err := observeFW4Classifier(ctx, after.Forward.Chain, lease.Forward.LeaseID, string(generated))
	if err != nil || classifier != latestClassifier {
		return empty, errors.Join(ErrChanged, err)
	}
	return FW4RoutedPreparation{SchemaVersion: domain.OpenWrtRoutedProgramVersion, Program: p, PathDigest: before.PathDigest, ReplyDigest: before.ReplyDigest,
		ClassifierJumpDigest: classifier.JumpDigest, ActiveClassifierDigest: classifier.ActiveDigest,
		CandidateDefinitionsDigest: observationDigest(fragment), CandidateFW4Digest: observationDigest(ruleset)}, nil
}

type fw4ClassifierObservation struct {
	JumpDigest   string
	ActiveDigest string
}

func observeFW4Classifier(ctx context.Context, chain, leaseID, generated string) (fw4ClassifierObservation, error) {
	var empty fw4ClassifierObservation
	const hook = "mangle_prerouting"
	name, target, comment := chain+"_pre", chain+"_cls", "switchyard:"+leaseID+":prerouting"
	path := fw4LeaseDirectory + "/" + name + ".nft"
	raw, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"firewall","type":"include"}`)
	if err != nil {
		return empty, errors.Join(ErrFW4RoutedAttachment, err)
	}
	var declarations struct {
		Values map[string]json.RawMessage `json:"values"`
	}
	if json.Unmarshal(raw, &declarations) != nil || !validFW4Include(declarations.Values[name], name, path, "chain-pre", hook) {
		return empty, fmt.Errorf("%w: committed UCI include", ErrFW4RoutedAttachment)
	}
	for section, data := range declarations.Values {
		var include struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(data, &include) != nil || section != name && include.Path == path {
			return empty, fmt.Errorf("%w: ambiguous include path", ErrFW4RoutedAttachment)
		}
	}
	dir, err := openFW4FragmentDirectory()
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	fragment, _, err := readFW4Fragment(int(dir.Fd()), name+".nft")
	if err != nil || strings.TrimSpace(string(fragment)) != `jump `+target+` comment "`+comment+`"` {
		return empty, fmt.Errorf("%w: owned jump fragment", ErrFW4RoutedAttachment)
	}
	anchor := `include "` + path + `"`
	_, tail, found := strings.Cut(generated, "\n\tchain "+hook+" {\n")
	body, _, closed := strings.Cut(tail, "\n\t}")
	if !found || !closed || strings.Count(generated, anchor) != 1 || !strings.Contains("\n"+body+"\n", "\n\t\t"+anchor+"\n") {
		return empty, fmt.Errorf("%w: generated include position", ErrFW4RoutedAttachment)
	}
	active, err := readActiveFW4Chain(ctx, hook)
	if err != nil || !startsWithFW4HookJump(active, hook, "prerouting", -150, target, comment) {
		return empty, fmt.Errorf("%w: active hook and first jump", ErrFW4RoutedAttachment)
	}
	classifier, err := readActiveFW4Chain(ctx, target)
	if err != nil || !validFW4ManagedChain(classifier, target) {
		return empty, fmt.Errorf("%w: active classifier chain", ErrFW4RoutedAttachment)
	}
	return fw4ClassifierObservation{JumpDigest: observationDigest(fragment), ActiveDigest: observationDigest(classifier)}, nil
}
