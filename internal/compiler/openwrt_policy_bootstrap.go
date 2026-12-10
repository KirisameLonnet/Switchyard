package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

const MaxOpenWrtBootstrapLeases = 64

// OpenWrtPolicyBootstrap retains independently checked unused route leases.
// Its dry-run preparation is never an installable publication.
type OpenWrtPolicyBootstrap struct {
	MarkSnapshot string                      `json:"markSnapshotSha256"`
	Leases       []OpenWrtPolicyLeaseWitness `json:"leases"`
}

type OpenWrtPolicyLeaseWitness struct {
	Lease         domain.OpenWrtPolicyRouteLease `json:"lease"`
	RoutingDigest string                         `json:"routingSha256"`
	ReplyDigest   string                         `json:"replySha256"`
}

func CompilationInputsRequestOpenWrtBootstrap(inputs domain.CompilationInputs) bool {
	if !OpenWrtPolicyNativeInputs(inputs) {
		return false
	}
	var template OpenWrtPolicyCapabilities
	return json.Unmarshal(inputs.Capabilities.Content, &template) == nil && template.Bootstrap != nil
}

func (c OpenWrtPolicyCapabilities) TemplateRouteLeases() []domain.OpenWrtPolicyRouteLease {
	if c.Bootstrap == nil {
		return c.Preparation.Candidate.Paths
	}
	leases := make([]domain.OpenWrtPolicyRouteLease, 0, len(c.Bootstrap.Leases))
	for _, witness := range c.Bootstrap.Leases {
		leases = append(leases, witness.Lease)
	}
	return leases
}

// NeutralOpenWrtPolicyDefinitions accepts exactly the two empty owned chains.
func NeutralOpenWrtPolicyDefinitions(lease domain.OpenWrtForwardLease, raw []byte) bool {
	if !lease.Valid() || len(raw) > 4096 {
		return false
	}
	tokens := strings.Fields(strings.NewReplacer("{", " { ", "}", " } ").Replace(string(raw)))
	forward := "swy_" + lease.LeaseID
	classifier := forward + "_cls"
	// The native registration creates an empty chain with an inert ownership
	// marker. Existing manually provisioned empty chains have no marker.
	if len(tokens) == 10 {
		markerIndex := 4
		if tokens[1] == classifier {
			markerIndex = 8
		}
		prefix := `"switchyard:` + lease.LeaseID + `:registration:`
		marker, correctPrefix := strings.CutPrefix(tokens[markerIndex], prefix)
		digest, correctSuffix := strings.CutSuffix(marker, `";`)
		if tokens[markerIndex-3] != forward || tokens[markerIndex-1] != "comment" ||
			!correctPrefix || !correctSuffix || !validPathDigest(digest) {
			return false
		}
		tokens = slices.Delete(tokens, markerIndex-1, markerIndex+1)
	}
	return slices.Equal(tokens, []string{"chain", forward, "{", "}", "chain", classifier, "{", "}"}) ||
		slices.Equal(tokens, []string{"chain", classifier, "{", "}", "chain", forward, "{", "}"})
}

func validOpenWrtPolicyBootstrap(c OpenWrtPolicyCapabilities) bool {
	model, p, bootstrap := c.Model, c.Preparation, c.Bootstrap
	if bootstrap == nil || !validPathDigest(bootstrap.MarkSnapshot) || len(bootstrap.Leases) == 0 || len(bootstrap.Leases) > MaxOpenWrtBootstrapLeases ||
		model.RemovalOf != "" || model.Scope == nil || len(model.Sources) == 0 || len(model.Egresses) == 0 ||
		len(p.Candidate.Paths) != 0 || !NeutralOpenWrtPolicyDefinitions(model.Lease, p.OriginalDefinitions) {
		return false
	}
	probe, err := CompileOpenWrtPolicyProgram(model.OwnerTenant, domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, model)
	if err != nil || !reflect.DeepEqual(probe, p.Candidate.Program) {
		return false
	}
	proved := map[int]bool{}
	type ingressKey struct {
		network string
		reply   netip.Prefix
	}
	ingresses := map[string]map[ingressKey]bool{}
	pathKeys := map[string]bool{}
	for _, witness := range bootstrap.Leases {
		row := witness.Lease
		route := row.Path
		native := route.Native
		if !validPathDigest(witness.RoutingDigest) || !validPathDigest(witness.ReplyDigest) || route.Forward != model.Lease ||
			route.Reply == nil || native.Device != p.Candidate.NamespaceDevice || native.Inode != p.Candidate.NamespaceInode ||
			!validPlanID(row.IngressNetwork) || !validPlanID(route.EgressNetwork) || row.IngressNetwork == route.EgressNetwork ||
			!validLinuxInterface(native.Ingress) || !validLinuxInterface(native.Egress) || native.Ingress == native.Egress ||
			native.WireGuard != nil || len(native.Packets) != 1 || native.Mark == 0 || native.Mask == 0 || native.Mark&native.Mask != native.Mark ||
			native.Table == 0 || native.Table == 253 || native.Table == 254 || native.Table == 255 ||
			native.LookupPriority == 0 || native.TerminalPriority <= native.LookupPriority {
			return false
		}
		packet := native.Packets[0]
		s := packet.Source
		reply, sections := route.Reply.IPv4, route.IPv4
		if s.Is6() {
			reply, sections = route.Reply.IPv6, route.IPv6
		}
		if !s.IsValid() || !s.IsGlobalUnicast() || !validAddress(s) || !packet.Destination.IsGlobalUnicast() ||
			!validAddress(packet.Destination) || s.BitLen() != packet.Destination.BitLen() || packet.DestinationLast.IsValid() ||
			(packet.DeviceRoute && packet.Gateway.IsValid() || !packet.DeviceRoute && (!packet.Gateway.IsGlobalUnicast() || !validAddress(packet.Gateway))) ||
			!reply.IsValid() || reply != reply.Masked() || !reply.Contains(s) || sections == nil ||
			!validPlanID(sections.Lookup) || !validPlanID(sections.Terminal) || !validPlanID(sections.Route) ||
			(route.IPv4 != nil) != s.Is4() || (route.IPv6 != nil) != s.Is6() ||
			route.Reply.IPv4.IsValid() != s.Is4() || route.Reply.IPv6.IsValid() != s.Is6() ||
			!slices.ContainsFunc(model.Sources, func(host domain.LinuxForwardBlock) bool {
				return host.Interface == native.Ingress && host.Source.Addr() == s
			}) {
			return false
		}
		i := slices.IndexFunc(model.Egresses, func(exit OpenWrtPolicyEgress) bool {
			return exit.Interface == native.Egress && exit.Gateway == packet.Gateway && exit.FamilyBits() == s.BitLen() && packet.DeviceRoute == !exit.Gateway.IsValid() &&
				exit.Mark == native.Mark && exit.Mask == native.Mask && exit.Table == native.Table &&
				exit.LookupPriority == native.LookupPriority && exit.TerminalPriority == native.TerminalPriority
		})
		if i < 0 {
			return false
		}
		exit := model.Egresses[i]
		if exit.MaxPacketBytes > 65535 || exit.MaxPacketBytes < 68 || s.Is6() && exit.MaxPacketBytes < 1280 {
			return false
		}
		proved[i] = true
		if ingresses[native.Ingress] == nil {
			ingresses[native.Ingress] = map[ingressKey]bool{}
		}
		ingresses[native.Ingress][ingressKey{row.IngressNetwork, reply}] = true
		raw, _ := json.Marshal(row)
		key := policyDigest(raw)
		if pathKeys[key] {
			return false
		}
		pathKeys[key] = true
	}
	if len(proved) != len(model.Egresses) {
		return false
	}
	for _, source := range model.Sources {
		matches := 0
		for path := range ingresses[source.Interface] {
			if path.reply.Contains(source.Source.Addr()) {
				matches++
			}
		}
		if matches != 1 {
			return false
		}
	}
	// Reuse the future preparation's declaration-index consistency checks,
	// including ambiguity between otherwise identical native destinations.
	_, err = BuildOpenWrtPolicyCandidateUsingLeases(probe, p.Candidate.NamespaceDevice, p.Candidate.NamespaceInode, c.TemplateRouteLeases())
	return err == nil
}

func OpenWrtDevicePolicyTargetInputs(challenge domain.DevicePolicyTargetChallenge, raw []byte) (domain.CompilationInputs, error) {
	var observed OpenWrtPolicyCapabilities
	var empty domain.CompilationInputs
	if !challenge.Valid() || len(raw) > domain.DevicePolicyTargetProofLimit || !decodeCanonicalArtifact(raw, &observed) ||
		observed.Bootstrap == nil || !validOpenWrtPolicyCapabilities(challenge.Scope.TenantID, observed) {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	model, scope := observed.Model, challenge.Scope
	if model.NodeID != scope.NodeID || model.NamespaceID != scope.NamespaceID || model.OwnerTenant != scope.TenantID {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	rows := make([]compileIngress, 0, len(model.Sources))
	for _, source := range model.Sources {
		rows = append(rows, compileIngress{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
			SubjectID: source.SubjectID, Interface: source.Interface, Sources: []netip.Prefix{source.Source}})
	}
	inputs := blankDevicePolicyInputs(challenge, rows, observed)
	byKind := map[domain.SnapshotKind]domain.Snapshot{domain.SnapshotInventory: inputs.Inventory, domain.SnapshotCapabilities: inputs.Capabilities}
	if _, err := readOpenWrtPolicyObservations(scope.TenantID, byKind); err != nil {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	return inputs, nil
}
