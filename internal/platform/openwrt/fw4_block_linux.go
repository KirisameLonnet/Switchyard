//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"time"

	"switchyard/internal/domain"
)

var ErrFW4BlockPlan = errors.New("OpenWrt forward block does not match the leased native state")
var ErrFW4Candidate = errors.New("OpenWrt native fw4 candidate failed syntax verification")

type FW4BlockPreparation struct {
	SchemaVersion              string                `json:"schemaVersion"`
	Observed                   FW4ForwardObservation `json:"observed"`
	CandidateDefinitionsDigest string                `json:"candidateDefinitionsSha256"`
	CandidateFW4Digest         string                `json:"candidateFw4Sha256"`
}

func PrepareFW4ForwardBlock(ctx context.Context, plan domain.OpenWrtForwardBlockPlan) (FW4BlockPreparation, error) {
	var empty FW4BlockPreparation
	if ctx == nil || !plan.Valid() {
		return empty, ErrFW4BlockPlan
	}
	current, err := ObserveFW4ForwardLease(ctx, plan.Lease)
	if err != nil {
		return empty, err
	}
	if priorFW4BlockState(current) != plan.Expected {
		return empty, ErrFW4BlockPlan
	}
	fragment := renderFW4Block(plan, current.Chain)
	if len(fragment) > maxFW4Fragment {
		return empty, ErrFW4BlockPlan
	}
	raw, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(raw) != current.Native.FW4GeneratedDigest {
		return empty, ErrChanged
	}
	candidate, ok := substituteFW4Definitions(raw, fragment, current.Chain)
	if !ok {
		return empty, ErrFW4Lease
	}
	check, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	cmd := exec.CommandContext(check, "/usr/sbin/nft", "--check", "--file", "-")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(candidate)
	cmd.Stdout, cmd.Stderr = &boundedObservation{}, &boundedObservation{}
	if err := cmd.Run(); err != nil {
		return empty, errors.Join(ErrFW4Candidate, err, check.Err())
	}
	fresh, err := ObserveFW4ForwardLease(ctx, plan.Lease)
	if err != nil || !reflect.DeepEqual(current, fresh) {
		return empty, errors.Join(ErrChanged, err)
	}
	return FW4BlockPreparation{SchemaVersion: domain.OpenWrtForwardBlockVersion, Observed: current,
		CandidateDefinitionsDigest: observationDigest(fragment), CandidateFW4Digest: observationDigest(candidate)}, nil
}

func priorFW4BlockState(current FW4ForwardObservation) domain.OpenWrtForwardBlockPrior {
	return domain.OpenWrtForwardBlockPrior{L3Device: current.Network.L3Device,
		NetworkDigest: current.Native.NetworkConfigDigest, FirewallDigest: current.Native.FirewallConfigDigest,
		DefinitionsDigest: current.DefinitionsDigest, JumpDigest: current.JumpDigest, ActiveChainDigest: current.ActiveChainDigest}
}

func renderFW4Block(plan domain.OpenWrtForwardBlockPlan, chain string) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "chain %s {\n", chain)
	for i, prefix := range plan.SourcePrefixes {
		family := "ip"
		if prefix.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&out, "\tiifname %q %s saddr %s counter drop comment \"switchyard:%s:block:%d\"\n",
			plan.Expected.L3Device, family, prefix, plan.Lease.LeaseID, i)
	}
	out.WriteString("}\n")
	return out.Bytes()
}

func substituteFW4Definitions(generated, fragment []byte, chain string) ([]byte, bool) {
	include := []byte("\n\tinclude \"" + fw4LeaseDirectory + "/" + chain + "_defs.nft\"\n")
	if bytes.Count(generated, include) != 1 {
		return nil, false
	}
	position := bytes.Index(generated, include)
	if len(generated)-len(include)+len(fragment)+1 > observationLimit {
		return nil, false
	}
	rendered := make([]byte, 0, len(generated)-len(include)+len(fragment)+1)
	rendered = append(rendered, generated[:position+1]...)
	rendered = append(rendered, fragment...)
	return append(rendered, generated[position+len(include):]...), true
}
