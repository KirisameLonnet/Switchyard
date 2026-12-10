package compiler

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

const (
	LinuxDevicePolicyCapabilitiesSchema = "switchyard.compile-linux-device-capabilities.v1"
	LinuxDevicePolicyReleaseCompiler    = "switchyard.linux-device-policy.release.v1"
	LinuxDevicePolicyPlanSchema         = "switchyard.linux-device-policy-plan.v1"
	// The v2 release publishes one local selector per policy group. The v1
	// release keeps its fixed, recompiled egress choice, so old artifacts and
	// old node profiles continue to verify unchanged.
	LinuxDevicePolicySelectorCapabilitiesSchema = "switchyard.compile-linux-device-capabilities.v2"
	LinuxDevicePolicySelectorReleaseCompiler    = "switchyard.linux-device-policy.release.v2"
	LinuxDevicePolicySelectorPlanSchema         = "switchyard.linux-device-policy-plan.v2"
)

type LinuxDevicePolicyCapabilities struct {
	SchemaVersion string                   `json:"schemaVersion"`
	Model         LinuxDevicePolicyModel   `json:"model"`
	ReturnTable   uint32                   `json:"returnTable"`
	DirectReplies []LinuxDevicePolicyReply `json:"directReplies"`
	WithdrawalOf  string                   `json:"withdrawalOf,omitempty"`
	ProgramDigest string                   `json:"programSha256,omitempty"`
}

type LinuxDevicePolicyReply struct {
	Interface string       `json:"interface"`
	Prefix    netip.Prefix `json:"prefix"`
}

func readLinuxDevicePolicyCapabilities(tenant string, snapshot domain.Snapshot) (LinuxDevicePolicyCapabilities, error) {
	var c LinuxDevicePolicyCapabilities
	if !decodeCanonicalArtifact(snapshot.Content, &c) ||
		c.SchemaVersion != LinuxDevicePolicyCapabilitiesSchema && c.SchemaVersion != LinuxDevicePolicySelectorCapabilitiesSchema ||
		c.Model.Scope.TenantID != tenant || !validPlanID(c.Model.Scope.NodeID) || !validPlanID(c.Model.Scope.NamespaceID) ||
		!validPlanID(c.Model.NFTVersion) || c.ReturnTable == 0 || c.ReturnTable == domain.LinuxLocalRouteTable ||
		c.WithdrawalOf != "" && !validPathDigest(c.WithdrawalOf) ||
		c.ProgramDigest != "" && !validPathDigest(c.ProgramDigest) {
		return LinuxDevicePolicyCapabilities{}, ErrInvalidPlan
	}
	scope, err := c.Model.Destinations.Canonical()
	if err != nil || !reflect.DeepEqual(scope, c.Model.Destinations) {
		return LinuxDevicePolicyCapabilities{}, ErrInvalidPlan
	}
	if _, err := linuxDeviceEgresses(c.Model); err != nil {
		return LinuxDevicePolicyCapabilities{}, err
	}
	return c, nil
}

func compileLinuxDevicePolicyRelease(tenant string, manifest domain.SnapshotManifest, byKind map[domain.SnapshotKind]domain.Snapshot,
	resolved domain.ResolvedPolicy,
) (mixedRouteCompilationV2, error) {
	var empty mixedRouteCompilationV2
	c, err := readLinuxDevicePolicyCapabilities(tenant, byKind[domain.SnapshotCapabilities])
	if err != nil {
		return empty, err
	}
	selectors := c.SchemaVersion == LinuxDevicePolicySelectorCapabilitiesSchema
	if selectors != (manifest.CompilerVersion == LinuxDevicePolicySelectorReleaseCompiler) {
		return empty, ErrInvalidPlan
	}
	if c.Model.RoutePool != nil {
		return empty, hostRouteUnsupported("capabilities.routePool", "this release requires verified native egress leases")
	}
	var inventory compileInventory
	if !decodeCanonicalArtifact(byKind[domain.SnapshotInventory].Content, &inventory) ||
		inventory.SchemaVersion != InventoryCompileSchema || !inventory.Complete || inventory.Scope != nil ||
		(len(inventory.Ingress) == 0) != (c.WithdrawalOf != "") ||
		resolved.Policy.Default == nil || resolved.Policy.Default.Kind != domain.ActionBlock || c.WithdrawalOf != "" && len(resolved.Policy.Rules) != 0 {
		return empty, ErrInvalidPlan
	}
	scope := c.Model.Scope
	sources := make([]domain.LinuxForwardBlock, 0, len(inventory.Ingress))
	for _, row := range inventory.Ingress {
		if row.TenantID != tenant || row.NodeID != scope.NodeID || row.NamespaceID != scope.NamespaceID || !validPlanID(row.SubjectID) ||
			!validLinuxInterface(row.Interface) || len(row.Sources) == 0 {
			return empty, ErrInvalidPlan
		}
		for _, address := range row.Sources {
			if !slices.ContainsFunc(c.Model.Sources, func(source domain.LinuxForwardBlock) bool {
				return source.Interface == row.Interface && source.Source == address
			}) {
				return empty, devicePolicyAmbiguous("inventory.ingress.sources", "device classifier is outside the registered Linux deployment")
			}
			sources = append(sources, domain.LinuxForwardBlock{SubjectID: row.SubjectID, Interface: row.Interface, Source: address})
		}
	}
	exits, err := linuxDeviceEgresses(c.Model)
	if err != nil {
		return empty, err
	}
	program, err := lowerLinuxDevicePolicy(c.Model, sources, exits, c.WithdrawalOf, selectors, func(domain.LinuxForwardBlock) domain.Policy {
		return resolved.Policy
	})
	if err != nil {
		return empty, err
	}
	if c.ProgramDigest != "" && LinuxRoutedProgramDigest(program) != c.ProgramDigest {
		return empty, ErrInvalidPlan
	}
	forward, pre, err := RenderLinuxHostRouteNFT(program)
	if err != nil {
		return empty, err
	}
	plan := LinuxStagedPlan{LinuxHostNativePlan: LinuxHostNativePlan{Program: program, ForwardingNFT: forward, PreroutingNFT: pre}}
	if len(program.Routes) != 0 {
		replies := linuxReturnCapability{Table: c.ReturnTable}
		for _, direct := range c.DirectReplies {
			replies.DirectRoutes = append(replies.DirectRoutes, linuxDirectRoute{direct.Interface, direct.Prefix})
		}
		if !replies.valid() {
			return empty, ErrUnverifiedPath
		}
		plan.Return, err = replies.lower(program, nil)
		if err != nil {
			return empty, err
		}
	}
	if !validLinuxDeviceStage(plan, selectors) {
		return empty, ErrInvalidPlan
	}
	schema := LinuxDevicePolicyPlanSchema
	linuxSchema := LinuxWireGuardRangePlanSchema
	if selectors {
		schema, linuxSchema = LinuxDevicePolicySelectorPlanSchema, LinuxSelectorPlanSchema
	}
	result := mixedRouteCompilationV2{SchemaVersion: schema, Inputs: manifest, Linux: []LinuxStagedPlan{plan},
		IR: mixedRouteIR{Policy: resolved, LinuxPlanSchema: linuxSchema}}
	steps, err := (mixedStageGraph{}).steps(result)
	if err != nil {
		return empty, err
	}
	ir, _ := json.Marshal(result.IR)
	identity, err := BindNativePlan(tenant, manifest, ir, steps)
	if err != nil {
		return empty, err
	}
	result.Steps, result.PlanHash = identity.Steps, identity.Hash
	return result, nil
}

func validLinuxDeviceStage(plan LinuxStagedPlan, selectors bool) bool {
	p := plan.Program
	if p.DevicePolicy == nil || !validPlanID(p.NodeID) || !validPlanID(p.NamespaceID) || !validPlanID(p.NFTVersion) ||
		len(plan.Paths)+len(plan.PrerequisiteScopes)+len(plan.ExistingSNAT)+len(plan.ReturnAttachments)+len(plan.MeshReturn)+len(plan.MeshEgress) != 0 ||
		len(plan.EgressAvailability) != 0 || plan.DNS != nil || selectors == false && len(p.Selectors) != 0 ||
		(len(p.Routes) == 0) != (plan.Return == nil) ||
		slices.ContainsFunc(p.Routes, func(route domain.LinuxRouteSelection) bool { return route.MeshOwned || route.DNSSet != "" }) {
		return false
	}
	if proof := plan.Return; proof != nil && (!proof.Valid(p) || len(proof.Transit)+len(proof.Gateways) != 0) {
		return false
	}
	forward, pre, err := RenderLinuxHostRouteNFT(p)
	return err == nil && bytes.Equal(forward, plan.ForwardingNFT) && bytes.Equal(pre, plan.PreroutingNFT)
}
