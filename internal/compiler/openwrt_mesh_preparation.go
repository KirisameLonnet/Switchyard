package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strconv"

	"switchyard/internal/domain"
)

var ErrOpenWrtMeshSourceOccupied = errors.New("OpenWrt mesh ingress overlaps an installed local source")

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
	if uint64(p.LocalSources) >= uint64(len(old.Routing.ManagedSources)) {
		return false
	}
	sources := old.Routing.ManagedSources[p.LocalSources:]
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
	if p == nil || !p.Valid() || !exactOpenWrtTerminalRetirement(*p) ||
		p.Predecessor.Receipt.Permit.Target.Scope != job.Scope ||
		!decodeOpenWrtMeshTemplate(job, &template) ||
		!validOpenWrtPolicyCapabilities(job.Scope.TenantID, template) || template.Bootstrap == nil {
		return OpenWrtPolicyModel{}, ErrInvalidPlan
	}
	old, model := p.Prior.Candidate.Program, template.Model
	if old.Lease != model.Lease || model.NodeID != job.Scope.NodeID || model.NamespaceID != job.Scope.NamespaceID ||
		model.DNS != nil || !reflect.DeepEqual(old.Scope, model.Scope) {
		return OpenWrtPolicyModel{}, ErrInvalidPlan
	}
	local, err := OpenWrtMeshLocalCandidate(job)
	if err != nil {
		return OpenWrtPolicyModel{}, err
	}
	model.Sources, model.Egresses = []domain.LinuxForwardBlock{}, []OpenWrtPolicyEgress{}
	if local == nil {
		model.RemovalOf = OpenWrtPolicyProgramDigest(old)
	} else {
		model.Sources = slices.Clone(local.Program.Routing.ManagedSources)
	}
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
	if uint64(p.LocalSources) > uint64(len(old.Candidate.Program.Routing.ManagedSources)) ||
		uint64(p.LocalRoutes) > uint64(len(old.Candidate.Program.Routing.Routes)) {
		return nil, ErrInvalidPlan
	}
	meshSources := old.Candidate.Program.Routing.ManagedSources[p.LocalSources:]
	meshRoutes := old.Candidate.Program.Routing.Routes[p.LocalRoutes:]
	removed := make(map[domain.MeshDeviceSource]bool, len(p.WithdrawSources))
	for _, source := range p.WithdrawSources {
		if removed[source] || source == (domain.MeshDeviceSource{SubjectID: p.SubjectID, Address: p.Source}) ||
			!slices.ContainsFunc(meshSources, func(known domain.LinuxForwardBlock) bool {
				return source.SubjectID == known.SubjectID && exactMeshDeviceAddress(known.Source, source.Address)
			}) || !slices.ContainsFunc(meshRoutes, func(route domain.LinuxRouteSelection) bool {
			return source.SubjectID == route.SubjectID && route.Source == source.Address && route.LastSource() == source.Address
		}) {
			return nil, ErrInvalidPlan
		}
		removed[source] = true
	}
	var indexes []int
	selected := false
	for i, route := range meshRoutes {
		i += int(p.LocalRoutes)
		if p.PFRetirement != nil && slices.ContainsFunc(p.PFRetirement.Peer.Sources, func(source domain.LinuxForwardBlock) bool {
			return source.SubjectID == route.SubjectID && source.Interface == route.Ingress && exactMeshDeviceAddress(source.Source, route.Source) && route.Source == route.LastSource()
		}) {
			continue
		}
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
	if p == nil || !p.Valid() || !validLinuxInterface(device) || reply != reply.Masked() || !reply.Contains(p.Source) {
		return empty, lease, ErrInvalidPlan
	}
	var template OpenWrtPolicyCapabilities
	if !decodeOpenWrtMeshTemplate(job, &template) ||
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

func decodeOpenWrtMeshTemplate(job domain.PolicyPreparationJob, template *OpenWrtPolicyCapabilities) bool {
	if job.OpenWrtMesh.LocalNeutral == nil {
		return job.BaseRevision == 0 && decodeCanonicalArtifact(job.Baseline.Capabilities.Content, template)
	}
	_, err := OpenWrtMeshLocalCandidate(job)
	return err == nil && decodeCanonicalArtifact(job.OpenWrtMesh.SealedTemplate, template)
}

// OpenWrtMeshLocalCandidate derives the local rules and path leases from the
// installed device-policy artifact. The receipt and prior artifact are pinned
// by the store and verified against the node journal before any write.
func OpenWrtMeshLocalCandidate(job domain.PolicyPreparationJob) (*domain.OpenWrtPolicyCandidate, error) {
	p := job.OpenWrtMesh
	if p == nil || !p.Valid() {
		return nil, ErrInvalidPlan
	}
	if p.LocalNeutral == nil {
		return nil, nil
	}
	proof := p.LocalNeutral.Installation
	var local OpenWrtPolicyCapabilities
	if proof.Scope() != job.Scope || proof.Permit.TargetRevision != job.BaseRevision ||
		!decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &local) || !validOpenWrtPolicyCapabilities(job.Scope.TenantID, local) ||
		local.Model.NamespaceID != job.Scope.NamespaceID || local.Model.NodeID != job.Scope.NodeID ||
		local.Bootstrap != nil || local.MeshLocalNeutral != nil || local.MeshLocalActive != nil || local.MeshRetirementOf != "" ||
		local.Preparation.CandidateDefinitionsDigest != proof.DefinitionsDigest {
		return nil, ErrInvalidPlan
	}
	if p.LocalSources == 0 {
		if local.Model.RemovalOf == "" {
			return nil, ErrInvalidPlan
		}
		return nil, nil
	}
	candidate := local.Preparation.Candidate
	if local.Model.RemovalOf != "" || candidate.Program.DNS != nil || candidate.PreviousDNS != nil || local.Preparation.DNS != nil ||
		uint64(p.LocalSources) != uint64(len(candidate.Program.Routing.ManagedSources)) ||
		uint64(p.LocalRoutes) != uint64(len(candidate.Paths)) {
		return nil, ErrInvalidPlan
	}
	if p.Prior != nil && !retainsOpenWrtLocalCandidate(p.Prior.Candidate, candidate) {
		return nil, ErrInvalidPlan
	}
	return &candidate, nil
}

// ProjectOpenWrtMeshTerminalProgram adds the selected host class to the
// classes the signed predecessor was serving in this native lease.
func ProjectOpenWrtMeshTerminalProgram(job domain.PolicyPreparationJob, device string, reply netip.Prefix) (OpenWrtPolicyModel, []domain.OpenWrtPolicyRouteLease, error) {
	model, lease, err := ProjectOpenWrtMeshTerminal(job, device, reply)
	if err != nil {
		return OpenWrtPolicyModel{}, nil, err
	}
	p := *job.OpenWrtMesh
	local, err := OpenWrtMeshLocalCandidate(job)
	if err != nil {
		return OpenWrtPolicyModel{}, nil, err
	}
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
		for _, source := range old.Routing.ManagedSources[p.LocalSources:] {
			if p.PFRetirement != nil && slices.Contains(p.PFRetirement.Peer.Sources, source) && slices.ContainsFunc(model.Sources, func(current domain.LinuxForwardBlock) bool {
				return current.Interface == source.Interface && current.Source == source.Source
			}) {
				continue // The explicit replacement owns this one address and attachment.
			}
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
		if r.DeviceRoute {
			exit.Family = domain.PathIPv4
			if r.Source.Is6() {
				exit.Family = domain.PathIPv6
			}
		}
		index := slices.IndexFunc(exits, func(other OpenWrtPolicyEgress) bool {
			return other.ID == exit.ID && other.FamilyBits() == exit.FamilyBits()
		})
		if index < 0 {
			exits = append(exits, exit)
		} else if exits[index] != exit {
			return OpenWrtPolicyModel{}, nil, ErrOpenWrtPolicyEgressLease
		}
		paths = append(paths, p.Prior.Candidate.Paths[i])
	}
	slices.SortFunc(sources, func(a, b domain.LinuxForwardBlock) int { return a.Source.Addr().Compare(b.Source.Addr()) })
	if local != nil {
		installed := local.Program.Routing.ManagedSources
		for _, source := range sources {
			if slices.ContainsFunc(installed, func(existing domain.LinuxForwardBlock) bool {
				return openWrtSourceOverlap(source, existing)
			}) {
				return OpenWrtPolicyModel{}, nil, ErrOpenWrtMeshSourceOccupied
			}
		}
		sources = append(slices.Clone(installed), sources...)
		paths = append(slices.Clone(local.Paths), paths...)
	}
	model.Sources, model.Egresses = sources, exits
	return model, paths, nil
}

func openWrtSourceOverlap(a, b domain.LinuxForwardBlock) bool {
	return a.Interface == b.Interface && a.Source.Overlaps(b.Source)
}

// CompileOpenWrtMeshPolicyProgram keeps the exact installed local source and
// route order in the same fw4 program, ahead of the newly compiled mesh rules
// for disjoint sources. The shared scope must retain the local bypass rules.
func CompileOpenWrtMeshPolicyProgram(tenant string, policy domain.Policy, model OpenWrtPolicyModel,
	local *domain.OpenWrtPolicyCandidate,
) (domain.OpenWrtPolicyProgram, error) {
	if local == nil {
		return CompileOpenWrtPolicyProgram(tenant, policy, model)
	}
	installed := local.Program
	localSources := installed.Routing.ManagedSources
	if tenant != model.OwnerTenant || installed.Lease != model.Lease || installed.RemovalOf != "" ||
		installed.Routing.NodeID != model.NodeID || installed.Routing.NamespaceID != model.NamespaceID ||
		installed.Routing.NFTVersion != model.NFTVersion || !reflect.DeepEqual(installed.Scope, model.Scope) ||
		installed.DNS != nil || model.DNS != nil || model.RemovalOf != "" || len(localSources) == 0 ||
		len(model.Sources) < len(localSources) || !slices.Equal(model.Sources[:len(localSources)], localSources) {
		return domain.OpenWrtPolicyProgram{}, ErrInvalidPlan
	}
	model.Sources = model.Sources[len(localSources):]
	for _, source := range model.Sources {
		if slices.ContainsFunc(localSources, func(existing domain.LinuxForwardBlock) bool {
			return openWrtSourceOverlap(source, existing)
		}) {
			return domain.OpenWrtPolicyProgram{}, ErrOpenWrtMeshSourceOccupied
		}
	}
	if len(model.Sources) == 0 {
		if policy.Default == nil || policy.Default.Kind != domain.ActionBlock || len(policy.Rules) != 0 || len(model.Egresses) != 0 {
			return domain.OpenWrtPolicyProgram{}, ErrInvalidPlan
		}
		installed.Routing.Forwarding.BaseDigest = model.ForwardingBaseDigest
		installed.Routing.Prerouting.BaseDigest = model.ClassifierBaseDigest
		return installed, ValidateOpenWrtPolicy(installed)
	}
	mesh, err := CompileOpenWrtPolicyProgram(tenant, policy, model)
	if err != nil {
		return domain.OpenWrtPolicyProgram{}, err
	}
	mesh.Routing.ManagedSources = append(slices.Clone(localSources), mesh.Routing.ManagedSources...)
	mesh.Routing.Routes = append(slices.Clone(installed.Routing.Routes), mesh.Routing.Routes...)
	if len(mesh.Routing.Routes) > maxHostRoutePairs {
		return domain.OpenWrtPolicyProgram{}, ErrPolicyClassLimit
	}
	return mesh, ValidateOpenWrtPolicy(mesh)
}

func retainsOpenWrtLocalCandidate(next, local domain.OpenWrtPolicyCandidate) bool {
	newProgram, oldProgram := next.Program, local.Program
	if newProgram.Lease != oldProgram.Lease || oldProgram.RemovalOf != "" || newProgram.RemovalOf != "" ||
		oldProgram.DNS != nil || newProgram.DNS != nil || !reflect.DeepEqual(newProgram.Scope, oldProgram.Scope) ||
		next.NamespaceDevice != local.NamespaceDevice || next.NamespaceInode != local.NamespaceInode ||
		newProgram.Routing.NodeID != oldProgram.Routing.NodeID || newProgram.Routing.NamespaceID != oldProgram.Routing.NamespaceID ||
		newProgram.Routing.NFTVersion != oldProgram.Routing.NFTVersion || local.PreviousDNS != nil ||
		len(local.Paths) != len(oldProgram.Routing.Routes) || len(next.Paths) < len(local.Paths) ||
		len(newProgram.Routing.Routes) < len(oldProgram.Routing.Routes) ||
		len(newProgram.Routing.ManagedSources) < len(oldProgram.Routing.ManagedSources) ||
		!slices.Equal(newProgram.Routing.ManagedSources[:len(oldProgram.Routing.ManagedSources)], oldProgram.Routing.ManagedSources) ||
		len(oldProgram.Routing.Routes) != 0 && !reflect.DeepEqual(newProgram.Routing.Routes[:len(oldProgram.Routing.Routes)], oldProgram.Routing.Routes) ||
		len(local.Paths) != 0 && !reflect.DeepEqual(next.Paths[:len(local.Paths)], local.Paths) {
		return false
	}
	for _, source := range newProgram.Routing.ManagedSources[len(oldProgram.Routing.ManagedSources):] {
		if slices.ContainsFunc(oldProgram.Routing.ManagedSources, func(existing domain.LinuxForwardBlock) bool {
			return openWrtSourceOverlap(source, existing)
		}) {
			return false
		}
	}
	return true
}

// BuildOpenWrtMeshPolicyCandidateUsingLeases checks the new leases separately
// so matching ingress prefixes on the same interface cannot replace the
// exact lease already protecting a different local source.
func BuildOpenWrtMeshPolicyCandidateUsingLeases(program domain.OpenWrtPolicyProgram, device, inode uint64,
	leases []domain.OpenWrtPolicyRouteLease, local *domain.OpenWrtPolicyCandidate,
) (domain.OpenWrtPolicyCandidate, error) {
	if local == nil {
		return BuildOpenWrtPolicyCandidateUsingLeases(program, device, inode, leases)
	}
	var empty domain.OpenWrtPolicyCandidate
	start := len(local.Paths)
	if len(program.Routing.Routes) < start || len(leases) < start || start != 0 && !reflect.DeepEqual(leases[:start], local.Paths) {
		return empty, ErrOpenWrtPolicyIngressLease
	}
	mesh := program
	mesh.Routing.Routes = mesh.Routing.Routes[start:]
	candidate, err := BuildOpenWrtPolicyCandidateUsingLeases(mesh, device, inode, leases[start:])
	if err != nil {
		return empty, err
	}
	candidate.Program = program
	candidate.Paths = append(slices.Clone(local.Paths), candidate.Paths...)
	if !retainsOpenWrtLocalCandidate(candidate, *local) {
		return empty, ErrOpenWrtPolicyIngressLease
	}
	return candidate, nil
}

// OpenWrtMeshFirstRoute is the count of installed local routes prepended to
// the candidate. Callers use it when checking mesh-only forwarding evidence.
func (plan OpenWrtPolicyCapabilities) OpenWrtMeshFirstRoute() int {
	if plan.MeshLocalActive != nil {
		return len(plan.MeshLocalActive.Paths)
	}
	return 0
}

func ValidateOpenWrtMeshPreparation(job domain.PolicyPreparationJob, raw []byte) bool {
	p := job.OpenWrtMesh
	if p == nil || !p.Valid() {
		return false
	}
	var actual, baseline OpenWrtPolicyCapabilities
	if !decodeCanonicalArtifact(raw, &actual) || !actual.EnrolledExecutionVerified || !validStagedOpenWrtPolicy(job.Scope.TenantID, actual) ||
		!decodeOpenWrtMeshTemplate(job, &baseline) || !reflect.DeepEqual(actual.MeshLocalNeutral, p.LocalNeutral) {
		return false
	}
	local, err := OpenWrtMeshLocalCandidate(job)
	if err != nil || !reflect.DeepEqual(actual.MeshLocalActive, local) {
		return false
	}
	var retires string
	if p.RetireTerminal && local != nil {
		retires = OpenWrtPolicyProgramDigest(p.Prior.Candidate.Program)
	}
	if actual.MeshRetirementOf != retires || !reflect.DeepEqual(actual.PFRetirement, p.PFRetirement) {
		return false
	}
	record := actual.Preparation
	var model OpenWrtPolicyModel
	var leases []domain.OpenWrtPolicyRouteLease
	if p.RetireTerminal {
		model, err = ProjectOpenWrtMeshTerminalRetirement(job)
		if local != nil {
			leases = local.Paths
		}
	} else {
		start := actual.OpenWrtMeshFirstRoute()
		index := slices.IndexFunc(record.Candidate.Program.Routing.Routes[start:], func(route domain.LinuxRouteSelection) bool {
			return openWrtMeshPacketMatches(*p, route) && route.SubjectID == p.SubjectID && route.EgressID == p.EgressID
		})
		if index < 0 {
			return false
		}
		path := record.Candidate.Paths[start+index].Path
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
		baselineDigest := old.CandidateDefinitionsDigest
		if p.PFRetirement != nil {
			w := p.PFRetirement.Withdrawal.Readback
			baselineDigest = w.DefinitionsDigest
			if record.PriorForwardDigest != w.ForwardDigest || record.PriorClassifierDigest != w.ClassifierDigest ||
				record.Expected.JumpDigest != w.ForwardJumpDigest || record.ClassifierJumpDigest != w.ClassifierJumpDigest {
				return false
			}
		}
		if !ValidOpenWrtPolicyPreparation(old) || old.Candidate.Program.Lease != model.Lease ||
			old.DNS != nil || old.Candidate.Program.DNS != nil || record.Expected.DefinitionsDigest != baselineDigest {
			return false
		}
		model.ForwardingBaseDigest = record.Expected.ActiveChainDigest
		model.ClassifierBaseDigest = record.ClassifierDigest
	} else {
		expected := baseline.Preparation.Expected.DefinitionsDigest
		if p.LocalNeutral != nil {
			i := p.LocalNeutral.Installation
			expected = i.DefinitionsDigest
			if record.PriorForwardDigest != i.ForwardDigest || record.PriorClassifierDigest != i.ClassifierDigest {
				return false
			}
			model.ForwardingBaseDigest = record.Expected.ActiveChainDigest
			model.ClassifierBaseDigest = record.ClassifierDigest
		}
		if record.Expected.DefinitionsDigest != expected || local == nil && !NeutralOpenWrtPolicyDefinitions(model.Lease, record.OriginalDefinitions) {
			return false
		}
	}
	if !reflect.DeepEqual(actual.Model, model) {
		return false
	}
	intent, err := ResolvePreparationIntent(job)
	if err != nil {
		return false
	}
	program, err := CompileOpenWrtMeshPolicyProgram(job.Scope.TenantID, intent.Policy, model, local)
	if err != nil || !reflect.DeepEqual(program, record.Candidate.Program) {
		return false
	}
	candidate, err := BuildOpenWrtMeshPolicyCandidateUsingLeases(program, record.Candidate.NamespaceDevice, record.Candidate.NamespaceInode, leases, local)
	return err == nil && reflect.DeepEqual(candidate.Paths, record.Candidate.Paths)
}
