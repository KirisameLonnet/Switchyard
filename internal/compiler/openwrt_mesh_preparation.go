package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strconv"

	"switchyard/internal/domain"
)

func OpenWrtMeshIntent(tenant string, p domain.OpenWrtMeshPreparation) ([]byte, error) {
	if !p.Valid() || !validPlanID(tenant) {
		return nil, ErrInvalidPlan
	}
	if p.RetireTerminal {
		if !exactOpenWrtTerminalRetirement(p) {
			return nil, ErrInvalidPlan
		}
		return json.Marshal(intentDocument{SchemaVersion: IntentSnapshotSchemaVersion, TenantID: tenant,
			Default: intentAction{Kind: "block"}, Groups: []intentGroup{}, Rules: []intentRule{}})
	}
	exactRule := func(id string, order int64, source, destination netip.Addr, egress string, protocol uint8, port uint16) intentRule {
		return intentRule{ID: id, Order: order, Action: intentAction{Kind: "route", Egress: &egress},
			Match: intentMatch{Sources: []string{netip.PrefixFrom(source, source.BitLen()).String()},
				Destinations: []string{netip.PrefixFrom(destination, destination.BitLen()).String()},
				Protocols:    []uint16{uint16(protocol)}, DestinationPorts: []intentPort{{First: port, Last: port}}}}
	}
	rules := []intentRule{exactRule("mesh-terminal", 1, p.Source, p.Destination, p.EgressID, p.Protocol, p.Port)}
	indexes, err := retainedOpenWrtMeshRoutes(p)
	if err != nil {
		return nil, err
	}
	for _, i := range indexes {
		r := p.Prior.Candidate.Program.Routing.Routes[i]
		rules = append(rules, exactRule("mesh-terminal-"+strconv.Itoa(i+1), int64(len(rules)+1),
			r.Source, r.Destination, r.EgressID, r.Transport.Protocol, r.Transport.First))
	}
	return json.Marshal(intentDocument{SchemaVersion: IntentSnapshotSchemaVersion, TenantID: tenant,
		Default: intentAction{Kind: "block"}, Groups: []intentGroup{}, Rules: rules})
}

func exactOpenWrtTerminalRetirement(p domain.OpenWrtMeshPreparation) bool {
	if !p.RetireTerminal || p.Prior == nil || !ValidOpenWrtPolicyPreparation(*p.Prior) {
		return false
	}
	old := p.Prior.Candidate.Program
	if old.RemovalOf != "" || old.DNS != nil || p.Prior.DNS != nil || len(old.Routing.Routes) == 0 {
		return false
	}
	sources := old.Routing.ManagedSources
	if len(sources) != len(p.WithdrawSources) {
		return false
	}
	seen := make(map[domain.MeshDeviceSource]bool, len(sources))
	for _, source := range p.WithdrawSources {
		if seen[source] || !slices.ContainsFunc(sources, func(known domain.LinuxForwardBlock) bool {
			return source.SubjectID == known.SubjectID && exactMeshDeviceAddress(known.Source, source.Address)
		}) {
			return false
		}
		seen[source] = true
	}
	return true
}

// ProjectOpenWrtMeshTerminalRetirement keeps the enrolled native lease and
// binds the empty fw4 batch to the exact installed predecessor.
func ProjectOpenWrtMeshTerminalRetirement(job domain.PolicyPreparationJob) (OpenWrtPolicyModel, error) {
	p := job.OpenWrtMesh
	var template OpenWrtPolicyCapabilities
	if p == nil || !p.Valid() || !exactOpenWrtTerminalRetirement(*p) || job.BaseRevision != 0 ||
		p.Predecessor.Receipt.Permit.Target.Scope != job.Scope ||
		!decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &template) ||
		!validOpenWrtPolicyCapabilities(job.Scope.TenantID, template) || template.Bootstrap == nil {
		return OpenWrtPolicyModel{}, ErrInvalidPlan
	}
	old, model := p.Prior.Candidate.Program, template.Model
	if old.Lease != model.Lease || model.NodeID != job.Scope.NodeID || model.NamespaceID != job.Scope.NamespaceID ||
		model.DNS != nil || !reflect.DeepEqual(old.Scope, model.Scope) {
		return OpenWrtPolicyModel{}, ErrInvalidPlan
	}
	model.Sources, model.Egresses = []domain.LinuxForwardBlock{}, []OpenWrtPolicyEgress{}
	model.RemovalOf = OpenWrtPolicyProgramDigest(old)
	return model, nil
}

func openWrtMeshPacketMatches(p domain.OpenWrtMeshPreparation, route domain.LinuxRouteSelection) bool {
	t := route.Transport
	return route.Source == p.Source && route.LastSource() == p.Source &&
		route.Destination == p.Destination && route.LastDestination() == p.Destination &&
		t != nil && t.Protocol == p.Protocol && t.First == p.Port && t.Last == p.Port
}

func retainedOpenWrtMeshRoutes(p domain.OpenWrtMeshPreparation) ([]int, error) {
	if !p.PreservePriorRoutes {
		return nil, nil
	}
	old := p.Prior
	if !ValidOpenWrtPolicyPreparation(*old) || old.DNS != nil || old.Candidate.Program.DNS != nil {
		return nil, ErrInvalidPlan
	}
	removed := make(map[domain.MeshDeviceSource]bool, len(p.WithdrawSources))
	for _, source := range p.WithdrawSources {
		if removed[source] || source == (domain.MeshDeviceSource{SubjectID: p.SubjectID, Address: p.Source}) ||
			!slices.ContainsFunc(old.Candidate.Program.Routing.ManagedSources, func(known domain.LinuxForwardBlock) bool {
				return source.SubjectID == known.SubjectID && exactMeshDeviceAddress(known.Source, source.Address)
			}) || !slices.ContainsFunc(old.Candidate.Program.Routing.Routes, func(route domain.LinuxRouteSelection) bool {
			return source.SubjectID == route.SubjectID && route.Source == source.Address && route.LastSource() == source.Address
		}) {
			return nil, ErrInvalidPlan
		}
		removed[source] = true
	}
	var indexes []int
	selected := false
	for i, route := range old.Candidate.Program.Routing.Routes {
		if openWrtMeshPacketMatches(p, route) {
			if route.SubjectID != p.SubjectID {
				return nil, ErrInvalidPlan
			}
			if len(removed) > 0 && route.EgressID != p.EgressID {
				return nil, ErrInvalidPlan
			}
			selected = true
			continue
		}
		t := route.Transport
		if route.LastSource() != route.Source || route.LastDestination() != route.Destination ||
			t == nil || t.First != t.Last || (t.Protocol != 6 && t.Protocol != 17) ||
			!old.Candidate.Paths[i].VerifyFW4Forwarding {
			return nil, ErrInvalidPlan
		}
		if removed[domain.MeshDeviceSource{SubjectID: route.SubjectID, Address: route.Source}] {
			continue
		}
		indexes = append(indexes, i)
	}
	if len(removed) > 0 && !selected {
		return nil, ErrInvalidPlan
	}
	// Every published class needs both a forward and a reply sample.
	if len(indexes) >= min(16, domain.MaxInventoryForwardingSamples/2) {
		return nil, ErrPolicyClassLimit
	}
	return indexes, nil
}

func exactMeshDeviceAddress(prefix netip.Prefix, address netip.Addr) bool {
	return prefix.IsValid() && prefix.Addr() == address && prefix.Bits() == address.BitLen()
}

// ProjectOpenWrtMeshTerminal reuses the node's verified fw4 attachment and
// reserved route table. The new source is pinned by the mesh job and its
// verified WireGuard receipt, independently of the node's LAN roles.
func ProjectOpenWrtMeshTerminal(job domain.PolicyPreparationJob, device string, reply netip.Prefix) (OpenWrtPolicyModel, domain.OpenWrtPolicyRouteLease, error) {
	var empty OpenWrtPolicyModel
	var lease domain.OpenWrtPolicyRouteLease
	p := job.OpenWrtMesh
	if p == nil || !p.Valid() || !validLinuxInterface(device) || reply != reply.Masked() || !reply.Contains(p.Source) || job.BaseRevision != 0 {
		return empty, lease, ErrInvalidPlan
	}
	var template OpenWrtPolicyCapabilities
	if !decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &template) ||
		!validOpenWrtPolicyCapabilities(job.Scope.TenantID, template) || template.Bootstrap == nil ||
		template.Model.NodeID != job.Scope.NodeID || template.Model.NamespaceID != job.Scope.NamespaceID ||
		template.Model.DNS != nil {
		return empty, lease, ErrOpenWrtPolicyEgressLease
	}
	model := template.Model
	for _, row := range template.TemplateRouteLeases() {
		if row.Path.EgressNetwork != p.EgressNetwork || row.Path.Native.Table != p.Table ||
			len(row.Path.Native.Packets) != 1 || row.Path.Native.Packets[0].Gateway != p.Gateway {
			continue
		}
		if lease.IngressNetwork != "" && (lease.Path.Native.Egress != row.Path.Native.Egress ||
			lease.Path.Native.Mark != row.Path.Native.Mark || lease.Path.Native.Mask != row.Path.Native.Mask ||
			lease.Path.Native.LookupPriority != row.Path.Native.LookupPriority || lease.Path.Native.TerminalPriority != row.Path.Native.TerminalPriority ||
			!reflect.DeepEqual(lease.Path.IPv4, row.Path.IPv4) || !reflect.DeepEqual(lease.Path.IPv6, row.Path.IPv6)) {
			return empty, domain.OpenWrtPolicyRouteLease{}, ErrOpenWrtPolicyEgressLease
		}
		lease = row
	}
	if lease.IngressNetwork == "" || device == lease.Path.Native.Egress {
		return empty, domain.OpenWrtPolicyRouteLease{}, ErrOpenWrtPolicyEgressLease
	}
	native := &lease.Path.Native
	index := slices.IndexFunc(model.Egresses, func(exit OpenWrtPolicyEgress) bool {
		return exit.Interface == native.Egress && exit.Table == native.Table && exit.Gateway == p.Gateway &&
			exit.Mark == native.Mark && exit.Mask == native.Mask && exit.LookupPriority == native.LookupPriority && exit.TerminalPriority == native.TerminalPriority
	})
	if index < 0 {
		return empty, domain.OpenWrtPolicyRouteLease{}, ErrOpenWrtPolicyEgressLease
	}
	exit := model.Egresses[index]
	exit.ID = p.EgressID
	if p.MaxPacketBytes != 0 {
		exit.MaxPacketBytes = min(exit.MaxPacketBytes, p.MaxPacketBytes)
	}
	model.Egresses = []OpenWrtPolicyEgress{exit}
	model.Sources = []domain.LinuxForwardBlock{{SubjectID: p.SubjectID, Interface: device, Source: netip.PrefixFrom(p.Source, p.Source.BitLen())}}
	lease.IngressNetwork, native.Ingress = p.IngressNetwork, device
	lease.VerifyFW4Forwarding = p.VerifyFW4Forwarding
	native.Packets = []domain.NativeRoutePacket{{Source: p.Source, Destination: p.Destination, Gateway: p.Gateway}}
	lease.Path.Reply = &domain.OpenWrtReplyPrefixes{}
	if p.Source.Is4() {
		lease.Path.Reply.IPv4 = reply
	} else {
		lease.Path.Reply.IPv6 = reply
	}
	return model, lease, nil
}

// ProjectOpenWrtMeshTerminalProgram adds the selected host class to the
// classes the signed predecessor was serving in this native lease.
func ProjectOpenWrtMeshTerminalProgram(job domain.PolicyPreparationJob, device string, reply netip.Prefix) (OpenWrtPolicyModel, []domain.OpenWrtPolicyRouteLease, error) {
	model, lease, err := ProjectOpenWrtMeshTerminal(job, device, reply)
	if err != nil {
		return OpenWrtPolicyModel{}, nil, err
	}
	p := *job.OpenWrtMesh
	indexes, err := retainedOpenWrtMeshRoutes(p)
	if err != nil {
		return OpenWrtPolicyModel{}, nil, err
	}
	sources := model.Sources
	exits := model.Egresses
	paths := []domain.OpenWrtPolicyRouteLease{lease}
	if p.PreservePriorRoutes {
		old := p.Prior.Candidate.Program
		if !reflect.DeepEqual(model.Scope, old.Scope) {
			return OpenWrtPolicyModel{}, nil, ErrInvalidPlan
		}
		for _, source := range old.Routing.ManagedSources {
			withdrawn := slices.ContainsFunc(p.WithdrawSources, func(removed domain.MeshDeviceSource) bool {
				return removed.SubjectID == source.SubjectID && exactMeshDeviceAddress(source.Source, removed.Address)
			})
			if !withdrawn && !slices.Contains(sources, source) {
				sources = append(sources, source)
			}
		}
	}
	for _, i := range indexes {
		r := p.Prior.Candidate.Program.Routing.Routes[i]
		exit := OpenWrtPolicyEgress{ID: r.EgressID, LeaseID: r.EgressLeaseID, Interface: r.Egress, Gateway: r.Gateway,
			Mark: r.Mark, Mask: r.Mask, Table: r.Table, LookupPriority: r.LookupPriority, TerminalPriority: r.TerminalPriority,
			MaxPacketBytes: r.MaxPacketBytes}
		index := slices.IndexFunc(exits, func(other OpenWrtPolicyEgress) bool {
			return other.ID == exit.ID && other.Gateway.BitLen() == exit.Gateway.BitLen()
		})
		if index < 0 {
			exits = append(exits, exit)
		} else if exits[index] != exit {
			return OpenWrtPolicyModel{}, nil, ErrOpenWrtPolicyEgressLease
		}
		paths = append(paths, p.Prior.Candidate.Paths[i])
	}
	slices.SortFunc(sources, func(a, b domain.LinuxForwardBlock) int { return a.Source.Addr().Compare(b.Source.Addr()) })
	model.Sources, model.Egresses = sources, exits
	return model, paths, nil
}

func ValidateOpenWrtMeshPreparation(job domain.PolicyPreparationJob, raw []byte) bool {
	p := job.OpenWrtMesh
	if p == nil || !p.Valid() {
		return false
	}
	var actual, baseline OpenWrtPolicyCapabilities
	if !decodeCanonicalArtifact(raw, &actual) || !actual.EnrolledExecutionVerified || !validStagedOpenWrtPolicy(job.Scope.TenantID, actual) ||
		!decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &baseline) {
		return false
	}
	record := actual.Preparation
	var model OpenWrtPolicyModel
	var leases []domain.OpenWrtPolicyRouteLease
	var err error
	if p.RetireTerminal {
		model, err = ProjectOpenWrtMeshTerminalRetirement(job)
	} else {
		index := slices.IndexFunc(record.Candidate.Program.Routing.Routes, func(route domain.LinuxRouteSelection) bool {
			return openWrtMeshPacketMatches(*p, route) && route.SubjectID == p.SubjectID && route.EgressID == p.EgressID
		})
		if index < 0 {
			return false
		}
		path := record.Candidate.Paths[index].Path
		reply := path.Reply.IPv4
		if p.Source.Is6() {
			reply = path.Reply.IPv6
		}
		model, leases, err = ProjectOpenWrtMeshTerminalProgram(job, path.Native.Ingress, reply)
	}
	if err != nil || record.Expected.JumpDigest != baseline.Preparation.Expected.JumpDigest ||
		record.ClassifierJumpDigest != baseline.Preparation.ClassifierJumpDigest {
		return false
	}
	if p.Prior != nil {
		old := *p.Prior
		if !ValidOpenWrtPolicyPreparation(old) || old.Candidate.Program.Lease != model.Lease ||
			old.DNS != nil || old.Candidate.Program.DNS != nil || record.Expected.DefinitionsDigest != old.CandidateDefinitionsDigest {
			return false
		}
		model.ForwardingBaseDigest = record.Expected.ActiveChainDigest
		model.ClassifierBaseDigest = record.ClassifierDigest
	} else if record.Expected.DefinitionsDigest != baseline.Preparation.Expected.DefinitionsDigest ||
		!NeutralOpenWrtPolicyDefinitions(model.Lease, record.OriginalDefinitions) {
		return false
	}
	if !reflect.DeepEqual(actual.Model, model) {
		return false
	}
	intent, err := ResolvePreparationIntent(job)
	if err != nil {
		return false
	}
	program, err := CompileOpenWrtPolicyProgram(job.Scope.TenantID, intent.Policy, model)
	if err != nil || !reflect.DeepEqual(program, record.Candidate.Program) {
		return false
	}
	candidate, err := BuildOpenWrtPolicyCandidateUsingLeases(program, record.Candidate.NamespaceDevice, record.Candidate.NamespaceInode, leases)
	return err == nil && reflect.DeepEqual(candidate.Paths, record.Candidate.Paths)
}
