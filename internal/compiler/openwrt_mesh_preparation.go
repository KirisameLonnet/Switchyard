package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

func OpenWrtMeshIntent(tenant string, p domain.OpenWrtMeshPreparation) ([]byte, error) {
	if !p.Valid() || !validPlanID(tenant) {
		return nil, ErrInvalidPlan
	}
	return json.Marshal(intentDocument{
		SchemaVersion: IntentSnapshotSchemaVersion, TenantID: tenant, Default: intentAction{Kind: "block"}, Groups: []intentGroup{},
		Rules: []intentRule{{ID: "mesh-terminal", Order: 1, Action: intentAction{Kind: "route", Egress: &p.EgressID},
			Match: intentMatch{Sources: []string{netip.PrefixFrom(p.Source, p.Source.BitLen()).String()},
				Destinations: []string{netip.PrefixFrom(p.Destination, p.Destination.BitLen()).String()},
				Protocols:    []uint16{uint16(p.Protocol)}, DestinationPorts: []intentPort{{First: p.Port, Last: p.Port}}}}},
	})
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

func ValidateOpenWrtMeshPreparation(job domain.PolicyPreparationJob, raw []byte) bool {
	p := job.OpenWrtMesh
	if p == nil || !p.Valid() {
		return false
	}
	var actual, baseline OpenWrtPolicyCapabilities
	if !decodeCanonicalArtifact(raw, &actual) || !actual.EnrolledExecutionVerified || !validStagedOpenWrtPolicy(job.Scope.TenantID, actual) ||
		!decodeCanonicalArtifact(job.Baseline.Capabilities.Content, &baseline) ||
		len(actual.Preparation.Candidate.Paths) != 1 {
		return false
	}
	record := actual.Preparation
	path := record.Candidate.Paths[0].Path
	reply := path.Reply.IPv4
	if p.Source.Is6() {
		reply = path.Reply.IPv6
	}
	model, lease, err := ProjectOpenWrtMeshTerminal(job, path.Native.Ingress, reply)
	if err != nil || !reflect.DeepEqual(record.Candidate.Paths[0], lease) ||
		record.Expected.JumpDigest != baseline.Preparation.Expected.JumpDigest ||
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
	return err == nil && reflect.DeepEqual(program, record.Candidate.Program)
}
