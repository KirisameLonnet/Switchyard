package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"switchyard/internal/domain"
)

const (
	MixedRouteReleaseCompilerV3    = "switchyard.mixed-route.release.v3"
	MixedRoutePlanSchemaV3         = "switchyard.mixed-route-plan.v3"
	MixedRouteCapabilitiesSchemaV3 = "switchyard.compile-mixed-capabilities.v3"
)

// MeshNativeReports freezes exactly the material required to re-derive a path.
// The authority must compare each signer with its live scope registration
// before using this material for an installation.
type MeshNativeReports struct {
	Signer              domain.NodeRecoverySigner                        `json:"signer"`
	AuthorityEpoch      string                                           `json:"authorityEpoch"`
	AuthorityGeneration uint64                                           `json:"authorityGeneration"`
	Observations        []domain.InventoryObservationView                `json:"observations"`
	InterfaceIdentities map[string]domain.InventoryInterfaceIdentityView `json:"interfaceIdentities"`
}

type MeshRouteInput struct {
	AuthorityID          string                         `json:"authorityId"`
	ObservedAt           time.Time                      `json:"observedAt"`
	EgressID             string                         `json:"egressId"`
	EgressRevision       uint64                         `json:"egressRevision,string,omitempty"`
	OriginIngressPointID string                         `json:"originIngressPointId,omitempty"`
	BaseRevision         uint64                         `json:"baseRevision,string"`
	Request              ObservedTopologyRequest        `json:"request"`
	Reports              []MeshNativeReports            `json:"reports"`
	Rebind               *MeshPathRebind                `json:"rebind,omitempty"`
	OpenWrt              *OpenWrtPolicyCapabilities     `json:"-"`
	PendingOpenWrt       *domain.OpenWrtMeshPreparation `json:"-"`
	PendingPF            *domain.OPNsenseMeshProbe      `json:"-"`
	PreparedPF           *OPNsensePolicyCapabilities    `json:"-"`
	ProposedPFOrigin     bool                           `json:"-"`
	PreparedPFPathDigest string                         `json:"-"`
	WithdrawPF           []domain.MeshDeviceSource      `json:"-"`
	WithdrawOpenWrt      []domain.MeshDeviceSource      `json:"-"`
	ReplaceMeshPaths     bool                           `json:"-"`
}

func IsStagedRouteCompiler(version string) bool {
	return version == MixedRouteReleaseCompilerV2 || version == MixedRouteReleaseCompilerV3 ||
		version == LinuxDevicePolicyReleaseCompiler || version == LinuxDevicePolicySelectorReleaseCompiler
}

func IsStagedRoutePlan(schema string) bool {
	return schema == MixedRoutePlanSchemaV2 || schema == MixedRoutePlanSchemaV3 ||
		schema == LinuxDevicePolicyPlanSchema || schema == LinuxDevicePolicySelectorPlanSchema
}

// MeshPathPin is included in the IR and therefore covered by PlanHash. It
// excludes unrelated signed inventory from the published release artifact.
type MeshPathPin struct {
	SubjectID            string                               `json:"subjectId"`
	OriginIngressPointID string                               `json:"originIngressPointId,omitempty"`
	EgressID             string                               `json:"egressId"`
	Source               netip.Addr                           `json:"source"`
	Destination          netip.Addr                           `json:"destination"`
	Forward              []RouteScope                         `json:"forward"`
	Return               []RouteScope                         `json:"return"`
	ForwardNative        []meshNativeHop                      `json:"forwardNative"`
	ReturnNative         []meshNativeHop                      `json:"returnNative"`
	Terminal             RoutePlatform                        `json:"terminalPlatform,omitempty"`
	TerminalProof        string                               `json:"terminalProofSha256,omitempty"`
	PFOrigin             domain.InventoryOPNsensePath         `json:"pfOrigin,omitzero"`
	PreparedPFOrigin     domain.InventoryOPNsensePreparedPath `json:"preparedPfOrigin,omitzero"`
	Choice               TopologyPathChoice                   `json:"choice"`
	Evidence             []domain.PathSnapshotRef             `json:"evidence"`
	VerifiedUntil        time.Time                            `json:"verifiedUntil"`
}

type meshNativeHop struct {
	Ingress string       `json:"ingress"`
	Egress  string       `json:"egress"`
	Prefix  netip.Prefix `json:"prefix"`
	Gateway netip.Addr   `json:"gateway,omitzero"`
}

func bindMeshPath(tenant string, input MeshRouteInput) (MeshPathPin, error) {
	var empty MeshPathPin
	if input.Request.TenantID != tenant || !validPlanID(input.EgressID) || len(input.Reports) < 2 || len(input.Reports) > MaxPathTraceStates {
		return empty, ErrUnverifiedPath
	}
	plan, err := rederiveMeshPath(input)
	if err != nil {
		return empty, err
	}
	return pinObservedMeshPath(input, plan)
}

func pinObservedMeshPath(input MeshRouteInput, plan ObservedTopologyPlan) (MeshPathPin, error) {
	var empty MeshPathPin
	pin := MeshPathPin{SubjectID: input.Request.SubjectID, EgressID: input.EgressID, Source: input.Request.Class.Source.First,
		Destination: input.Request.Class.Destination.First, Forward: meshScopes(plan.ForwardScopes), Return: meshScopes(plan.ReturnScopes),
		Choice: plan.Choice, Evidence: plan.Evidence, VerifiedUntil: plan.VerifiedUntil.UTC()}
	pin.ForwardNative = meshNativeHops(input.Reports, pin.Forward, plan.Witness.Trace.Forward, plan.Choice.Forward, plan.Witness.ForwardHops, plan.ForwardExit)
	pin.ReturnNative = meshNativeHops(input.Reports, pin.Return, plan.Witness.Trace.Return, plan.Choice.Return, plan.Witness.ReturnHops, plan.ReturnExit)
	if plan.ForwardOrigin.Model == domain.InventoryForwardingOPNsenseOriginModel {
		pin.PFOrigin = plan.ForwardOrigin.OPNsense
	}
	if plan.ForwardOrigin.Model == domain.InventoryForwardingOPNsensePreparedModel {
		pin.PreparedPFOrigin = plan.ForwardOrigin.PreparedOPNsense
		if input.OriginIngressPointID != "" {
			point, ok := meshOriginIngressPoint(input)
			if !ok || point != input.OriginIngressPointID {
				return empty, ErrUnverifiedPath
			}
			pin.OriginIngressPointID = point
		}
	}
	if plan.ForwardExit.Model == domain.InventoryForwardingOpenWrtTerminalModel {
		pin.Terminal = RoutePlatformOpenWrt
		pin.TerminalProof = plan.ForwardExit.NativeSHA256
	}
	if !pin.valid() || !input.ObservedAt.Before(pin.VerifiedUntil) {
		return empty, ErrUnverifiedPath
	}
	return pin, nil
}

func meshOriginIngressPoint(input MeshRouteInput) (string, bool) {
	var point string
	origin := input.Request.Origin
	for _, report := range input.Reports {
		if report.Signer.Scope != origin.Scope {
			continue
		}
		for _, view := range report.Observations {
			if view.Freshness != domain.InventoryFresh || view.LastObservation == nil {
				continue
			}
			o := view.LastObservation.Observation
			if o.Scope.NodeRecoveryScope != origin.Scope || o.Source.Kind != domain.InventoryOPNsenseConfigd ||
				!o.FreshAt(input.ObservedAt) ||
				!observedSourceIdentity(o.Snapshot.Clients, origin.InterfaceID, input.Request.SourceCandidateID, input.Request.Class.Source.First) {
				continue
			}
			if point != "" && point != o.Scope.IngressPointID {
				return "", false
			}
			point = o.Scope.IngressPointID
		}
	}
	return point, point != ""
}

func rederiveMeshPath(input MeshRouteInput) (ObservedTopologyPlan, error) {
	reports := make([]WireGuardTopologyNode, 0, len(input.Reports))
	for _, report := range input.Reports {
		reports = append(reports, WireGuardTopologyNode{Signer: report.Signer, Catalog: domain.InventoryCatalogView{
			Complete: true, AuthorityEpoch: report.AuthorityEpoch, AuthorityGeneration: report.AuthorityGeneration,
			Observations: report.Observations, InterfaceIdentities: report.InterfaceIdentities,
		}})
	}
	return PlanObservedTopologyPath(input.AuthorityID, input.ObservedAt, input.Request, reports)
}

// SameMeshPathOnCurrentReports revalidates an already selected path if a node
// published a newer signed snapshot. The caller still pins the current
// native records in its transaction and honors the original proof deadline.
func SameMeshPathOnCurrentReports(previous MeshRouteInput, reports []MeshNativeReports, now time.Time) bool {
	oldPath, err := rederiveMeshPath(previous)
	if err != nil {
		return false
	}
	old, err := pinObservedMeshPath(previous, oldPath)
	if err != nil || !now.Before(old.VerifiedUntil) {
		return false
	}
	for _, scope := range old.Forward {
		if !reflect.DeepEqual(meshReportCapacity(previous.Reports, scope, previous.ObservedAt), meshReportCapacity(reports, scope, now)) {
			return false
		}
	}
	current := previous
	current.Reports, current.ObservedAt = reports, now
	current.Request.Previous = &old.Choice
	nextPath, err := rederiveMeshPath(current)
	if err != nil {
		return false
	}
	next, err := pinObservedMeshPath(current, nextPath)
	return err == nil && old.PFOrigin == next.PFOrigin && old.PreparedPFOrigin == next.PreparedPFOrigin &&
		old.OriginIngressPointID == next.OriginIngressPointID &&
		old.Terminal == next.Terminal && old.TerminalProof == next.TerminalProof &&
		reflect.DeepEqual(old.Choice, next.Choice) &&
		reflect.DeepEqual(oldPath.Witness.ForwardHops, nextPath.Witness.ForwardHops) &&
		reflect.DeepEqual(oldPath.Witness.ReturnHops, nextPath.Witness.ReturnHops) &&
		slices.Equal(old.Forward, next.Forward) && slices.Equal(old.Return, next.Return) &&
		slices.Equal(old.ForwardNative, next.ForwardNative) && slices.Equal(old.ReturnNative, next.ReturnNative)
}

func meshNativeHops(nodes []MeshNativeReports, scopes []RouteScope, direction domain.DirectionalPathInput,
	selections []domain.ForwardingSelection, observed []domain.PathHopObservation, terminal domain.InventoryForwardingSample,
) []meshNativeHop {
	if len(direction.States) != len(scopes) || len(selections)+1 != len(scopes) {
		return nil
	}
	var hops []meshNativeHop
	for i, state := range direction.States {
		egress, prefix, gateway := terminal.OutgoingID, terminal.Prefix, terminal.Gateway
		if i < len(selections) {
			egress = selections[i].OutgoingInterfaceID
			index := slices.IndexFunc(observed, func(hop domain.PathHopObservation) bool { return hop.Selection == selections[i] })
			if index < 0 {
				return nil
			}
			prefix, gateway = observed[index].SelectedPrefix, observed[index].Gateway
		}
		hops = append(hops, meshNativeHop{meshNativeName(nodes, scopes[i], state.IngressInterfaceID), meshNativeName(nodes, scopes[i], egress), prefix, gateway})
	}
	return hops
}

func meshNativeName(nodes []MeshNativeReports, scope RouteScope, id string) string {
	name := ""
	for _, node := range nodes {
		if node.Signer.Scope.NodeID != scope.NodeID || node.Signer.Scope.NamespaceID != scope.NamespaceID {
			continue
		}
		for _, view := range node.Observations {
			if view.LastObservation == nil || view.Freshness != domain.InventoryFresh {
				continue
			}
			o := view.LastObservation.Observation
			ref := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: id}
			if node.InterfaceIdentities[ref.Digest()].State != domain.InventoryIdentityConfirmed {
				continue
			}
			for _, iface := range o.Snapshot.Interfaces {
				if iface.InterfaceID == id {
					if name != "" && name != iface.NativeName {
						return ""
					}
					name = iface.NativeName
				}
			}
		}
	}
	return name
}

func meshScopes(nodes []domain.NodeRecoveryScope) []RouteScope {
	scopes := make([]RouteScope, 0, len(nodes))
	for _, node := range nodes {
		scopes = append(scopes, RouteScope{node.NodeID, node.NamespaceID})
	}
	return scopes
}

func (p MeshPathPin) valid() bool {
	if !validPlanID(p.SubjectID) || !validPlanID(p.EgressID) || !p.Source.IsGlobalUnicast() || !p.Destination.IsGlobalUnicast() ||
		p.OriginIngressPointID != "" && (!p.PreparedPFOrigin.Valid() || !validPlanID(p.OriginIngressPointID)) ||
		(p.Terminal != "" || p.TerminalProof != "") && (p.Terminal != RoutePlatformOpenWrt || !validPathDigest(p.TerminalProof)) ||
		p.Source.BitLen() != p.Destination.BitLen() || p.Source == p.Destination || p.VerifiedUntil.IsZero() || len(p.Evidence) == 0 {
		return false
	}
	if !validMeshDirection(p.Forward, p.Choice.Forward, p.ForwardNative, p.Destination) ||
		!validMeshDirection(p.Return, p.Choice.Return, p.ReturnNative, p.Source) ||
		p.Forward[0] != p.Return[len(p.Return)-1] || p.Return[0] != p.Forward[len(p.Forward)-1] {
		return false
	}
	if p.PreparedPFOrigin != (domain.InventoryOPNsensePreparedPath{}) {
		facts := p.PreparedPFOrigin
		fwd, reply := p.ForwardNative[0], p.ReturnNative[len(p.ReturnNative)-1]
		return p.PFOrigin == (domain.InventoryOPNsensePath{}) && facts.Valid() &&
			facts.Return.Destination == p.Source && facts.Destination == p.Destination &&
			facts.Return.Device == fwd.Ingress && facts.NextHop.Device == fwd.Egress && facts.NextHop.Destination == fwd.Gateway &&
			fwd.Prefix == netip.PrefixFrom(p.Destination, p.Destination.BitLen()) && reply.Ingress == fwd.Egress &&
			reply.Egress == facts.Return.Device && reply.Prefix == facts.Return.Prefix && reply.Gateway == facts.Return.Gateway
	}
	if p.PFOrigin == (domain.InventoryOPNsensePath{}) {
		return true
	}
	native := p.PFOrigin
	fwd, reply := p.ForwardNative[0], p.ReturnNative[len(p.ReturnNative)-1]
	rule := native.Rule.Rule
	return native.Valid() && rule.Source == p.Source && rule.Destination == p.Destination && rule.Device == fwd.Ingress &&
		rule.TargetGateway.Device == fwd.Egress && rule.TargetGateway.NextHop == fwd.Gateway &&
		fwd.Prefix == netip.PrefixFrom(p.Destination, p.Destination.BitLen()) && reply.Ingress == fwd.Egress &&
		reply.Egress == rule.Device && reply.Prefix == native.Return.Prefix && reply.Gateway == native.Return.Gateway
}

func (p MeshPathPin) hasPFOrigin() bool { return p.PFOrigin.Valid() || p.PreparedPFOrigin.Valid() }

func validMeshDirection(scopes []RouteScope, selections []domain.ForwardingSelection, hops []meshNativeHop, dest netip.Addr) bool {
	if len(scopes) < 2 || len(scopes) > MaxPathTraceStates || len(selections) != len(scopes)-1 || len(hops) != len(scopes) {
		return false
	}
	seen := make(map[string]bool, len(scopes))
	for i, scope := range scopes {
		if !validPlanID(scope.NodeID) || !validPlanID(scope.NamespaceID) || seen[scope.NodeID] ||
			!hops[i].validFor(dest) {
			return false
		}
		seen[scope.NodeID] = true
	}
	return true
}

func (h meshNativeHop) validFor(dest netip.Addr) bool {
	return validLinuxInterface(h.Ingress) && validLinuxInterface(h.Egress) && h.Prefix.IsValid() && h.Prefix == h.Prefix.Masked() &&
		h.Prefix.Contains(dest) && (!h.Gateway.IsValid() || h.Gateway.BitLen() == dest.BitLen() && h.Gateway.Zone() == "" &&
		(h.Gateway.IsGlobalUnicast() || h.Gateway.IsLinkLocalUnicast()))
}

// LinuxMeshReturnPath is a read-only main-table lookup required by a staged
// mesh operation, including the downstream stages waiting for this proof.
type LinuxMeshReturnPath struct {
	Source          netip.Addr   `json:"source"`
	Destination     netip.Addr   `json:"destination"`
	Ingress         string       `json:"ingress"`
	Egress          string       `json:"egress"`
	Prefix          netip.Prefix `json:"prefix"`
	Gateway         netip.Addr   `json:"gateway,omitzero"`
	Consumers       []RouteScope `json:"consumers"`
	OpenWrtConsumer *RouteScope  `json:"openWrtConsumer,omitempty"`
}

func (p LinuxMeshReturnPath) valid() bool {
	native := meshNativeHop{p.Ingress, p.Egress, p.Prefix, p.Gateway}
	return (p.OpenWrtConsumer == nil || len(p.Consumers) > 0 && p.Consumers[0] == *p.OpenWrtConsumer) &&
		p.Source.IsGlobalUnicast() && p.Destination.IsGlobalUnicast() &&
		p.Source.BitLen() == p.Destination.BitLen() && p.Source != p.Destination && native.validFor(p.Destination)
}

func meshReturnPaths(pins []MeshPathPin, scope RouteScope) []LinuxMeshReturnPath {
	var paths []LinuxMeshReturnPath
	for _, pin := range pins {
		if !pin.valid() {
			continue
		}
		i := slices.Index(pin.Return, scope)
		if i < 0 {
			continue
		}
		hop := pin.ReturnNative[i]
		path := LinuxMeshReturnPath{Source: pin.Destination, Destination: pin.Source, Ingress: hop.Ingress, Egress: hop.Egress,
			Prefix: hop.Prefix, Gateway: hop.Gateway, Consumers: slices.Clone(pin.Return[:i])}
		if i > 0 && pin.Terminal == RoutePlatformOpenWrt {
			terminal := pin.Return[0]
			path.OpenWrtConsumer = &terminal
		}
		paths = append(paths, path)
	}
	return paths
}

func validMeshStagePrograms(pins []MeshPathPin, plans []LinuxStagedPlan, openWrt []OpenWrtPolicyCapabilities) bool {
	for _, plan := range plans {
		if !reflect.DeepEqual(plan.MeshReturn, meshReturnPaths(pins, plan.scope())) {
			return false
		}
	}
	for _, pin := range pins {
		if !pin.valid() {
			return false
		}
		for i, scope := range pin.Forward {
			if i == 0 && pin.hasPFOrigin() {
				continue // The scoped PF rule and terminal FIB are checked independently.
			}
			nativeOpenWrt := slices.ContainsFunc(openWrt, func(plan OpenWrtPolicyCapabilities) bool { return plan.scope() == scope })
			if nativeOpenWrt != (i == len(pin.Forward)-1 && pin.Terminal == RoutePlatformOpenWrt) {
				return false
			}
			if nativeOpenWrt {
				continue // Independently bound to the precise terminal hop by validStagedOpenWrtPolicies.
			}
			index := slices.IndexFunc(plans, func(plan LinuxStagedPlan) bool { return plan.scope() == scope })
			if index < 0 || !slices.ContainsFunc(plans[index].Program.Routes, func(route domain.LinuxRouteSelection) bool {
				hop := pin.ForwardNative[i]
				return route.EgressID == pin.EgressID && route.Source == pin.Source && route.LastSource() == pin.Source &&
					route.Destination == pin.Destination && route.LastDestination() == pin.Destination &&
					route.Ingress == hop.Ingress && route.Egress == hop.Egress && route.Gateway == hop.Gateway
			}) {
				return false
			}
		}
	}
	return true
}

func meshPathPins(tenant string, inputs []MeshRouteInput) ([]MeshPathPin, error) {
	if len(inputs) == 0 || len(inputs) > 16 {
		return nil, ErrUnverifiedPath
	}
	pins := make([]MeshPathPin, 0, len(inputs))
	for _, input := range inputs {
		pin, err := bindMeshPath(tenant, input)
		if err != nil {
			return nil, err
		}
		pins = append(pins, pin)
	}
	return pins, nil
}

type mixedMeshCapabilities struct {
	mixedCapabilityObservation
	Mesh              []MeshRouteInput              `json:"mesh"`
	MeshPools         []LinuxMeshAllocation         `json:"meshPools,omitempty"`
	LinuxDNSResolvers []domain.LinuxMeshDNSResolver `json:"linuxDnsResolvers,omitempty"`
	LinuxDNSGroups    []domain.DNSDomainGroup       `json:"linuxDnsGroups,omitempty"`
	OpenWrt           []OpenWrtPolicyCapabilities   `json:"openWrt,omitempty"`
	PreparedPF        []OPNsensePolicyCapabilities  `json:"preparedPf,omitempty"`
	RetiringLinux     []domain.LinuxRoutedProgram   `json:"retiringLinux,omitempty"`
	RetireRevision    uint64                        `json:"retireRevision,string,omitempty"`
}

func readMixedMeshCapabilities(capabilities domain.Snapshot) (mixedCapabilityObservation, []MeshRouteInput, error) {
	frozen, err := decodeMixedMeshCapabilities(capabilities)
	return frozen.mixedCapabilityObservation, frozen.Mesh, err
}

// MeshPolicyDisplayName identifies an initially unpublished policy associated
// with the operator-registered automatic Linux mesh pools.
func MeshPolicyDisplayName(inputs domain.CompilationInputs) string {
	if inputs.Generation == 0 {
		return ""
	}
	data, err := decodeMixedMeshCapabilities(inputs.Capabilities)
	if err != nil || len(data.MeshPools) == 0 || len(data.OPNsense) != 0 && string(data.OPNsense) != "null" {
		return ""
	}
	return "多跳出口策略"
}

func decodeMixedMeshCapabilities(snapshot domain.Snapshot) (mixedMeshCapabilities, error) {
	var frozen mixedMeshCapabilities
	if !decodeCanonicalArtifact(snapshot.Content, &frozen) || frozen.SchemaVersion != MixedRouteCapabilitiesSchemaV3 ||
		len(frozen.Mesh) == 0 && len(frozen.MeshPools) == 0 && frozen.RetireRevision == 0 || len(frozen.MeshPools) > MaxPathTraceStates ||
		frozen.RetireRevision == 0 && len(frozen.RetiringLinux) != 0 ||
		frozen.RetireRevision != 0 && (len(frozen.Mesh)+len(frozen.LinuxDNS) != 0 || len(frozen.RetiringLinux) > MaxPathTraceStates) {
		return mixedMeshCapabilities{}, ErrUnverifiedPath
	}
	return frozen, nil
}

func readStagedObservations(tenant, version string, byKind map[domain.SnapshotKind]domain.Snapshot) (hostObservations, opnsenseObservations, []MeshPathPin, error) {
	if version == MixedRouteReleaseCompilerV2 {
		host, pf, err := readMixedObservationVersion(tenant, byKind, MixedRouteInventorySchemaV2, MixedRouteCapabilitiesSchemaV2)
		return host, pf, nil, err
	}
	return readMixedV3Observations(tenant, byKind)
}

func readMixedV3Observations(tenant string, byKind map[domain.SnapshotKind]domain.Snapshot) (hostObservations, opnsenseObservations, []MeshPathPin, error) {
	capabilitiesSnapshot := byKind[domain.SnapshotCapabilities]
	data, err := decodeMixedMeshCapabilities(capabilitiesSnapshot)
	if err != nil {
		return hostObservations{}, opnsenseObservations{}, nil, err
	}
	if err := validateLinuxMeshDNSCapabilities(tenant, data); err != nil {
		return hostObservations{}, opnsenseObservations{}, nil, err
	}
	capabilities := data.mixedCapabilityObservation
	var pins []MeshPathPin
	if len(data.Mesh) != 0 {
		pins, err = meshPathPins(tenant, data.Mesh)
		if err != nil {
			return hostObservations{}, opnsenseObservations{}, nil, err
		}
	}
	observedPF, err := meshOriginOPNsenseObservations(tenant, data.Mesh, pins)
	if err != nil {
		return hostObservations{}, opnsenseObservations{}, nil, err
	}
	capabilitiesSnapshot = mixedCapabilitiesV2Sections(capabilitiesSnapshot, capabilities)
	sections := map[domain.SnapshotKind]domain.Snapshot{domain.SnapshotInventory: byKind[domain.SnapshotInventory], domain.SnapshotCapabilities: capabilitiesSnapshot}
	if len(capabilities.OPNsense) != 0 && string(capabilities.OPNsense) != "null" {
		if len(data.MeshPools) != 0 || len(observedPF.rules) != 0 || len(data.PreparedPF) != 0 {
			return hostObservations{}, opnsenseObservations{}, nil, ErrUnverifiedPath
		}
		host, pf, err := readMixedObservationVersion(tenant, sections, MixedRouteInventorySchemaV2, MixedRouteCapabilitiesSchemaV2)
		return host, pf, pins, err
	}
	var inventory mixedObservation
	shape := mixedObservationSchema(hostInventorySchema(), opnsenseInventorySchema())
	delete(shape.fields, "opnsense")
	if decodeBlockSnapshot(sections[domain.SnapshotInventory], shape, &inventory) != nil || inventory.SchemaVersion != MixedRouteInventorySchemaV2 {
		return hostObservations{}, opnsenseObservations{}, nil, ErrUnverifiedPath
	}
	if len(data.MeshPools) != 0 || directPreparedAppliancePaths(pins) || data.RetireRevision != 0 && len(data.RetiringLinux) == 0 {
		host, err := populateOwnedMeshRoutes(tenant, inventory.Linux, capabilities.Linux, data.Mesh, pins, data.MeshPools)
		host.dns = capabilities.LinuxDNS
		return host, observedPF, pins, err
	}
	host, err := readHostObservationsWithStagedReturn(tenant, map[domain.SnapshotKind]domain.Snapshot{
		domain.SnapshotInventory: {Content: inventory.Linux}, domain.SnapshotCapabilities: {Content: capabilities.Linux},
	}, true)
	host.dns = capabilities.LinuxDNS
	return host, observedPF, pins, err
}

// MixedMeshPublicationInputs supplies the authenticated-signer checks and the
// freshness check needed before producing a new preview or publication.
func MixedMeshPublicationInputs(tenant string, capabilities domain.Snapshot, now time.Time) ([]MeshRouteInput, error) {
	version, err := ReleaseCompilerVersion(capabilities)
	if err != nil || version != MixedRouteReleaseCompilerV3 {
		return nil, err
	}
	_, inputs, err := readMixedMeshCapabilities(capabilities)
	if err != nil {
		return nil, err
	}
	if len(inputs) == 0 {
		return nil, nil
	}
	pins, err := meshPathPins(tenant, inputs)
	if err != nil {
		return nil, err
	}
	for i, pin := range pins {
		if now.Before(inputs[i].ObservedAt) || !now.Before(pin.VerifiedUntil) {
			return nil, CompileDiagnostic{Code: "stale-input", Field: "capabilities.mesh", Details: "verified route evidence has expired"}
		}
	}
	return inputs, nil
}

func MixedMeshPFRetirementSuccessors(capabilities domain.Snapshot) []domain.PFScopeRetirementSuccessor {
	data, err := decodeMixedMeshCapabilities(capabilities)
	if err != nil {
		return nil
	}
	var proofs []domain.PFScopeRetirementSuccessor
	for _, terminal := range data.OpenWrt {
		if terminal.PFRetirement != nil {
			proofs = append(proofs, *terminal.PFRetirement)
		}
	}
	return proofs
}

// PrepareMixedMeshInputs retains the already-owned native leases and freezes
// the newly authorized path for exactly one base policy revision.
func PrepareMixedMeshInputs(inputs domain.CompilationInputs, path MeshRouteInput, now time.Time) (domain.CompilationInputs, error) {
	version, err := ReleaseCompilerVersion(inputs.Capabilities)
	if err != nil || version != MixedRouteReleaseCompilerV2 && version != MixedRouteReleaseCompilerV3 {
		return domain.CompilationInputs{}, CompileDiagnostic{Code: "unsupported-capability", Field: "capabilities.mesh", Details: "the policy has no staged native preparation"}
	}
	var data mixedMeshCapabilities
	if version == MixedRouteReleaseCompilerV3 {
		data, err = decodeMixedMeshCapabilities(inputs.Capabilities)
	} else {
		err = json.Unmarshal(inputs.Capabilities.Content, &data.mixedCapabilityObservation)
	}
	if err != nil {
		return domain.CompilationInputs{}, err
	}
	newPin, err := bindMeshPath(inputs.TenantID, path)
	if err != nil {
		return domain.CompilationInputs{}, CompileDiagnostic{Code: "unreachable-path", Field: "capabilities.mesh",
			NodeID: path.Request.Origin.Scope.NodeID, Details: "current signed reports cannot reproduce the selected path"}
	}
	if version == MixedRouteReleaseCompilerV3 && !newPin.directPreparedAppliances() {
		if len(data.MeshPools) != 0 {
			if err := addSignedMeshPools(inputs.TenantID, &data, newPin, path); err != nil {
				return domain.CompilationInputs{}, err
			}
		} else if len(data.Mesh) != 0 && len(data.PreparedPF) != 0 && len(data.OpenWrt) != 0 {
			priorPins, err := meshPathPins(inputs.TenantID, data.Mesh)
			if err == nil && directPreparedAppliancePaths(priorPins) {
				if err := addSignedMeshPools(inputs.TenantID, &data, newPin, path); err != nil {
					return domain.CompilationInputs{}, err
				}
			}
		}
	}
	openWrtChanged := false
	if path.OpenWrt != nil {
		terminal := path.OpenWrt
		if newPin.Terminal != RoutePlatformOpenWrt || terminal.scope() != newPin.Forward[len(newPin.Forward)-1] ||
			newPin.TerminalProof != terminal.Preparation.RoutingDigest || !validStagedOpenWrtPolicy(inputs.TenantID, *terminal) {
			return domain.CompilationInputs{}, CompileDiagnostic{Code: "unreachable-path", Field: "capabilities.openWrt",
				NodeID: terminal.Model.NodeID, Details: "the signed terminal route does not match the native candidate"}
		}
		index := slices.IndexFunc(data.OpenWrt, func(other OpenWrtPolicyCapabilities) bool { return other.scope() == terminal.scope() })
		if index < 0 {
			data.OpenWrt = append(data.OpenWrt, *terminal)
			openWrtChanged = true
		} else {
			openWrtChanged = !reflect.DeepEqual(data.OpenWrt[index], *terminal)
			data.OpenWrt[index] = *terminal
		}
		slices.SortFunc(data.OpenWrt, func(a, b OpenWrtPolicyCapabilities) int { return compareHostScopes(a.scope(), b.scope()) })
		path.OpenWrt = nil
	}
	pfChanged := false
	if path.PreparedPF != nil {
		policy := *path.PreparedPF
		if !validMeshPFPreparation(inputs.TenantID, policy) || !newPin.PreparedPFOrigin.Valid() ||
			pfPolicyScope(policy.Preparation) != newPin.Forward[0] || policy.Preparation.Digest() != newPin.PreparedPFOrigin.PreparationDigest {
			return domain.CompilationInputs{}, CompileDiagnostic{Code: "unreachable-path", Field: "capabilities.preparedPf",
				NodeID: policy.Preparation.Program.Model.NodeID, Details: "the signed ingress route does not match the native candidate"}
		}
		index := slices.IndexFunc(data.PreparedPF, func(other OPNsensePolicyCapabilities) bool {
			return pfPolicyScope(other.Preparation) == pfPolicyScope(policy.Preparation)
		})
		if index < 0 {
			data.PreparedPF = append(data.PreparedPF, policy)
			pfChanged = true
		} else {
			pfChanged = !reflect.DeepEqual(data.PreparedPF[index], policy)
			data.PreparedPF[index] = policy
		}
		slices.SortFunc(data.PreparedPF, func(a, b OPNsensePolicyCapabilities) int {
			return compareHostScopes(pfPolicyScope(a.Preparation), pfPolicyScope(b.Preparation))
		})
		path.PreparedPF = nil
	}
	path.ProposedPFOrigin = false
	data.RetireRevision, data.RetiringLinux = 0, nil
	if path.ReplaceMeshPaths {
		data.Mesh = nil
	}
	if path.Rebind != nil {
		data.Mesh = slices.DeleteFunc(data.Mesh, func(prior MeshRouteInput) bool {
			return slices.Contains(path.Rebind.WithdrawnPaths, MeshPathIdentity(prior))
		})
	}
	// Two expired preparations cannot be refreshed one at a time while
	// preserving each other. Start a new review with only usable evidence.
	data.Mesh = slices.DeleteFunc(data.Mesh, func(prior MeshRouteInput) bool {
		if prior.BaseRevision != path.BaseRevision {
			return true
		}
		pin, err := bindMeshPath(inputs.TenantID, prior)
		return err != nil || !now.Before(pin.VerifiedUntil)
	})
	index := slices.IndexFunc(data.Mesh, func(other MeshRouteInput) bool {
		return path.Request.SubjectID == other.Request.SubjectID && reflect.DeepEqual(path.Request.Class, other.Request.Class)
	})
	if index < 0 {
		data.Mesh = append(data.Mesh, path)
	} else {
		prior := data.Mesh[index]
		priorPin, err := bindMeshPath(inputs.TenantID, prior)
		if err == nil && prior.BaseRevision == path.BaseRevision && prior.EgressID == path.EgressID && prior.EgressRevision == path.EgressRevision &&
			now.Before(priorPin.VerifiedUntil) && reflect.DeepEqual(priorPin.Choice, newPin.Choice) &&
			slices.Equal(priorPin.ForwardNative, newPin.ForwardNative) && slices.Equal(priorPin.ReturnNative, newPin.ReturnNative) &&
			reflect.DeepEqual(prior.Rebind, path.Rebind) &&
			reflect.DeepEqual(prior.Reports, path.Reports) && !openWrtChanged && !pfChanged {
			return inputs, nil
		}
		data.Mesh[index] = path
	}
	data.OpenWrt = slices.DeleteFunc(data.OpenWrt, func(plan OpenWrtPolicyCapabilities) bool {
		return !slices.ContainsFunc(data.Mesh, func(route MeshRouteInput) bool {
			exit := route.Request.Exit.Scope
			return exit.NodeID == plan.Model.NodeID && exit.NamespaceID == plan.Model.NamespaceID
		})
	})
	data.PreparedPF = slices.DeleteFunc(data.PreparedPF, func(plan OPNsensePolicyCapabilities) bool {
		scope := pfPolicyScope(plan.Preparation)
		return !slices.ContainsFunc(data.Mesh, func(route MeshRouteInput) bool {
			origin := route.Request.Origin.Scope
			return origin.NodeID == scope.NodeID && origin.NamespaceID == scope.NamespaceID
		})
	})
	data.SchemaVersion = MixedRouteCapabilitiesSchemaV3
	content, err := json.Marshal(data)
	if err != nil {
		return domain.CompilationInputs{}, err
	}
	inputs.Generation++
	inputs.Capabilities.Version = "mesh-" + policyDigest(content)
	inputs.Capabilities.Content = content
	inputs.Capabilities.Digest = policyDigest(content)
	return inputs, nil
}

// PreviousMixedMeshChoice reads a preference only. The new topology search
// must independently prove all of its edges before it can keep this path.
func PreviousMixedMeshChoice(inputs domain.CompilationInputs, subject, egress string, packets PacketClass) *TopologyPathChoice {
	_, requests, err := readMixedMeshCapabilities(inputs.Capabilities)
	if err != nil {
		return nil
	}
	for _, stored := range requests {
		if stored.Request.SubjectID != subject || stored.EgressID != egress || !reflect.DeepEqual(stored.Request.Class, packets) {
			continue
		}
		pin, err := bindMeshPath(inputs.TenantID, stored)
		if err == nil {
			return &pin.Choice
		}
	}
	return nil
}

// PublishedMeshRequests recovers the selection of every published host
// class. Its older evidence only supplies a path preference for a fresh
// lookup and does not authorize any new release.
func PublishedMeshRequests(inputs domain.CompilationInputs) ([]MeshRouteInput, error) {
	version, err := ReleaseCompilerVersion(inputs.Capabilities)
	if err != nil || version != MixedRouteReleaseCompilerV3 {
		return nil, err
	}
	_, paths, err := readMixedMeshCapabilities(inputs.Capabilities)
	if err != nil {
		return nil, err
	}
	for i := range paths {
		pin, err := bindMeshPath(inputs.TenantID, paths[i])
		if err != nil {
			return nil, err
		}
		paths[i].Request.Previous = &pin.Choice
		paths[i].Reports = nil
	}
	return paths, nil
}

// WithdrawMeshDeviceIntent removes exact device selectors from the immutable
// intent. Unrelated rules, rule order and references stay in the candidate.
func WithdrawMeshDeviceIntent(content []byte, sources []netip.Addr) ([]byte, error) {
	var doc intentDocument
	if len(content) > MaxIntentSnapshotBytes || len(sources) == 0 || validateIntentJSON(content) != nil ||
		json.Unmarshal(content, &doc) != nil || doc.SchemaVersion != IntentSnapshotSchemaVersion || doc.Default.Kind != "block" {
		return nil, ErrInvalidPlan
	}
	containsSource := func(value string) bool {
		prefix, err := netip.ParsePrefix(value)
		return err == nil && prefix.Bits() == prefix.Addr().BitLen() && slices.Contains(sources, prefix.Addr())
	}
	ruleCount := len(doc.Rules)
	doc.Rules = slices.DeleteFunc(doc.Rules, func(rule intentRule) bool {
		return !rule.Match.NegateSources && len(rule.Match.SourceGroups) == 0 && len(rule.Match.Sources) != 0 &&
			!slices.ContainsFunc(rule.Match.Sources, func(value string) bool { return !containsSource(value) })
	})
	changed := len(doc.Rules) != ruleCount
	for i := range doc.Rules {
		match := &doc.Rules[i].Match
		if match.NegateSources {
			continue
		}
		before := len(match.Sources)
		match.Sources = slices.DeleteFunc(match.Sources, containsSource)
		changed = changed || len(match.Sources) != before
	}
	if !changed {
		return nil, ErrInvalidPlan
	}
	return json.Marshal(doc)
}

func ValidateMixedMeshPreparation(inputs domain.CompilationInputs) error {
	host, _, pins, err := readMixedV3Observations(inputs.TenantID, map[domain.SnapshotKind]domain.Snapshot{
		domain.SnapshotCapabilities: inputs.Capabilities, domain.SnapshotInventory: inputs.Inventory,
	})
	if err != nil {
		if errors.Is(err, ErrUnverifiedPath) {
			return CompileDiagnostic{Code: "unreachable-path", Field: "capabilities.meshInputs",
				Details: "the frozen mixed inputs could not reconstruct the set of routes"}
		}
		return err
	}
	capabilities, err := decodeMixedMeshCapabilities(inputs.Capabilities)
	if err != nil {
		return err
	}
	if _, err := stagedPFPreparations(inputs.TenantID, capabilities.PreparedPF, pins); err != nil {
		return err
	}
	openWrt := make(map[RouteScope]OpenWrtPolicyCapabilities, len(capabilities.OpenWrt))
	for _, plan := range capabilities.OpenWrt {
		if !validStagedOpenWrtPolicy(inputs.TenantID, plan) {
			return mixedPathDiagnostic(plan.scope(), "the OpenWrt native preparation is incomplete")
		}
		openWrt[plan.scope()] = plan
	}
	for _, pin := range pins {
		for i, scope := range pin.Forward {
			if i == 0 && pin.hasPFOrigin() {
				continue
			}
			if plan, exists := openWrt[scope]; exists {
				p := plan.Preparation
				reply := slices.Index(pin.Return, scope)
				matched := false
				for j := plan.OpenWrtMeshFirstRoute(); j < len(p.Candidate.Paths); j++ {
					if matchesStagedOpenWrtRoute(p, j, pin, i, reply) {
						matched = true
						break
					}
				}
				if !matched {
					return mixedPathDiagnostic(scope, "the selected OpenWrt exit or return path has no exact native preparation")
				}
				continue
			}
			hop := pin.ForwardNative[i]
			local := compileNodeScope{scope.NodeID, scope.NamespaceID}
			egress, exists := scopedHostEgress(host.leases[local].Egresses, pin.EgressID, pin.Source.BitLen())
			if !exists || egress.Interface != hop.Egress || egress.Gateway != hop.Gateway {
				return mixedPathDiagnostic(scope, "the selected next hop does not have a matching native lease")
			}
			found := false
			for key, prepared := range host.witnesses {
				if key.scope != local || key.egress != pin.EgressID || key.iif != hop.Ingress || key.source != pin.Source ||
					key.destination != pin.Destination || key.sourceLast.IsValid() || key.destinationLast.IsValid() ||
					i == 0 && key.subject != pin.SubjectID {
					continue
				}
				if i == 0 && (!meshPreparedPathMatches(prepared.witness.Path.Trace.Forward, prepared.trace.Forward, pin.Forward, pin.ForwardNative) ||
					!meshPreparedPathMatches(prepared.witness.Path.Trace.Return, prepared.trace.Return, pin.Return, pin.ReturnNative)) {
					continue
				}
				found = true
				break
			}
			if !found {
				return mixedPathDiagnostic(scope, "the selected path has no matching prepared host pair")
			}
		}
		for _, scope := range pin.Return {
			if scope == pin.Forward[0] && pin.hasPFOrigin() {
				continue
			}
			if _, exists := openWrt[scope]; exists && slices.Contains(pin.Forward, scope) {
				continue
			}
			local := compileNodeScope{scope.NodeID, scope.NamespaceID}
			if len(host.ingresses[local]) == 0 {
				return mixedPathDiagnostic(scope, "the return path has no managed node stage")
			}
		}
	}
	return nil
}

func (g mixedStageGraph) addMeshOrder(pins []MeshPathPin, plans []LinuxStagedPlan, openWrt []OpenWrtPolicyCapabilities) error {
	for _, pin := range pins {
		if !pin.valid() {
			return ErrUnverifiedPath
		}
		for _, direction := range [][]RouteScope{pin.Forward, pin.Return} {
			for _, scope := range direction {
				if scope == pin.Forward[0] && pin.hasPFOrigin() {
					continue
				}
				index := slices.IndexFunc(plans, func(plan LinuxStagedPlan) bool { return plan.scope() == scope })
				if index < 0 && !slices.ContainsFunc(openWrt, func(plan OpenWrtPolicyCapabilities) bool { return plan.scope() == scope }) {
					return mixedPathDiagnostic(scope, "selected scope has no native return preparation")
				}
			}
		}
		for i, sender := range pin.Forward[:len(pin.Forward)-1] {
			receiver := pin.Forward[i+1]
			g.add(mixedStageRef{sender, domain.ActivateIngress}, mixedStageRef{receiver, domain.ActivateIngress})
			g.add(mixedStageRef{receiver, domain.ActivateIngress}, mixedStageRef{sender, domain.ProtectIngress})
		}
		for i, sender := range pin.Return[:len(pin.Return)-1] {
			for _, receiver := range pin.Return[i+1:] {
				g.add(mixedStageRef{sender, domain.PrepareReturn}, mixedStageRef{receiver, domain.PrepareReturn})
			}
		}
	}
	return nil
}

func bindMeshPreparedIngress(pins []MeshPathPin, plans []LinuxStagedPlan, witnesses map[RouteScope][]domain.PathWitnessInput) error {
	for _, pin := range pins {
		if pin.hasPFOrigin() {
			continue
		}
		origin := pin.Forward[0]
		found := false
		for _, plan := range plans {
			if plan.scope() != origin {
				continue
			}
			for i, route := range plan.Program.Routes {
				if route.SubjectID != pin.SubjectID || route.EgressID != pin.EgressID || route.Source != pin.Source || route.LastSource() != pin.Source ||
					route.Destination != pin.Destination || route.LastDestination() != pin.Destination {
					continue
				}
				path, selected := witnesses[origin][i], plan.Paths[i]
				if !meshPreparedPathMatches(path.Trace.Forward, selected.Forward, pin.Forward, pin.ForwardNative) ||
					!meshPreparedPathMatches(path.Trace.Return, selected.Return, pin.Return, pin.ReturnNative) {
					return mixedPathDiagnostic(origin, "prepared route differs from verified mesh path")
				}
				found = true
			}
		}
		if !found {
			return mixedPathDiagnostic(origin, "no prepared native route covers the verified device and exit")
		}
	}
	return nil
}

func meshPreparedPathMatches(input domain.DirectionalPathInput, trace domain.DirectionalPathTrace, scopes []RouteScope, hops []meshNativeHop) bool {
	states := make(map[string]domain.ForwardingState, len(input.States))
	for _, state := range input.States {
		states[state.ID] = state
	}
	if len(trace.StateIDs) != len(scopes) {
		return false
	}
	for i, state := range trace.StateIDs {
		if states[state].NodeID != scopes[i].NodeID || states[state].IngressInterfaceID != hops[i].Ingress ||
			i < len(trace.Selections) && trace.Selections[i].OutgoingInterfaceID != hops[i].Egress {
			return false
		}
	}
	return true
}

func mixedCapabilitiesV2Sections(snapshot domain.Snapshot, capabilities mixedCapabilityObservation) domain.Snapshot {
	capabilities.SchemaVersion = MixedRouteCapabilitiesSchemaV2
	snapshot.Content, _ = json.Marshal(capabilities)
	return snapshot
}
