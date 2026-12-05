package compiler

import (
	"bytes"
	"fmt"
	"slices"

	"switchyard/internal/domain"
)

// OpenWrtPFRetirementPrograms contains two ordered writes for one verified
// terminal. Protection retains every active classifier. Withdrawal removes
// only the selected forwarding and classifier rules while keeping the drop.
type OpenWrtPFRetirementPrograms struct {
	Protection domain.OpenWrtPolicyCandidate
	Withdrawal domain.OpenWrtPolicyCandidate
	Sources    []domain.LinuxForwardBlock
}

func ProjectOpenWrtPFRetirement(checkpoint OpenWrtPolicyCapabilities, peer domain.PFScopeRetirementPeer) (OpenWrtPFRetirementPrograms, error) {
	var empty OpenWrtPFRetirementPrograms
	active := checkpoint.Preparation.Candidate
	p := active.Program
	if p.Routing.NodeID != peer.Scope.NodeID || p.Routing.NamespaceID != peer.Scope.NamespaceID || checkpoint.Model.OwnerTenant != peer.Scope.TenantID ||
		p.RemovalOf != "" || p.DNS != nil || active.PreviousDNS != nil || len(active.Paths) != len(p.Routing.Routes) ||
		ValidateOpenWrtPolicy(p) != nil || len(peer.Sources) == 0 || len(peer.Sources) > len(p.Routing.ManagedSources) {
		return empty, ErrInvalidPlan
	}
	sources := make([]domain.LinuxForwardBlock, 0, len(peer.Sources))
	for _, installed := range p.Routing.ManagedSources {
		if slices.Contains(peer.Sources, installed) {
			sources = append(sources, installed)
		}
	}
	if len(sources) != len(peer.Sources) {
		return empty, ErrInvalidPlan
	}
	withdrawal := active
	withdrawal.Program.Routing.Routes = nil
	withdrawal.Paths = nil
	removed := make(map[domain.LinuxForwardBlock]bool, len(sources))
	for i, route := range p.Routing.Routes {
		disabled := false
		for _, source := range sources {
			if source.Interface != route.Ingress || source.Source.Addr().BitLen() != route.Source.BitLen() {
				continue
			}
			last := route.Source
			if route.SourceLast.IsValid() {
				last = route.SourceLast
			}
			if source.Source.Addr().Compare(route.Source) < 0 || source.Source.Addr().Compare(last) > 0 {
				continue
			}
			if source.Source.Bits() != route.Source.BitLen() || source.Source.Addr() != route.Source || last != route.Source {
				return empty, ErrInvalidPlan
			}
			disabled = true
			removed[source] = true
		}
		if !disabled {
			withdrawal.Program.Routing.Routes = append(withdrawal.Program.Routing.Routes, route)
			withdrawal.Paths = append(withdrawal.Paths, active.Paths[i])
		}
	}
	if len(removed) != len(sources) || ValidateOpenWrtPolicy(withdrawal.Program) != nil {
		return empty, ErrInvalidPlan
	}
	return OpenWrtPFRetirementPrograms{Protection: active, Withdrawal: withdrawal, Sources: sources}, nil
}

// RenderOpenWrtPFRetirement inserts the scope-limited drops at the head of
// the leased forwarding chain. It does not change ordinary policy rendering.
func RenderOpenWrtPFRetirement(candidate domain.OpenWrtPolicyCandidate, sources []domain.LinuxForwardBlock) ([]byte, error) {
	program := candidate.Program
	fragment, err := RenderOpenWrtPolicy(program)
	if err != nil || len(sources) == 0 || len(sources) > len(program.Routing.ManagedSources) {
		return nil, ErrInvalidPlan
	}
	selected := make(map[domain.LinuxForwardBlock]bool, len(sources))
	for _, source := range sources {
		if source.Source.Bits() != source.Source.Addr().BitLen() || selected[source] || !slices.Contains(program.Routing.ManagedSources, source) {
			return nil, ErrInvalidPlan
		}
		selected[source] = true
	}
	anchor := []byte("chain swy_" + program.Lease.LeaseID + " {\n")
	before, after, found := bytes.Cut(fragment, anchor)
	if !found || bytes.Contains(after, anchor) {
		return nil, ErrInvalidPlan
	}
	var result bytes.Buffer
	result.Write(before)
	result.Write(anchor)
	protected := make(map[domain.LinuxForwardBlock]bool, len(sources))
	for i, rule := range OpenWrtPolicyScopeRules(program, false) {
		if source := slices.IndexFunc(sources, func(source domain.LinuxForwardBlock) bool {
			return source.Interface == rule.Interface && source.Source == rule.Source
		}); source >= 0 {
			renderOpenWrtScopeRule(&result, rule, "drop", fmt.Sprintf("switchyard:%s:retirement:%d", program.Lease.LeaseID, i))
			protected[sources[source]] = true
		}
	}
	result.Write(after)
	if len(protected) != len(sources) || result.Len() > MaxOpenWrtFW4Fragment {
		return nil, ErrInvalidPlan
	}
	return result.Bytes(), nil
}
