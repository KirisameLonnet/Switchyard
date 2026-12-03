package domain

import (
	"net/netip"
	"reflect"
)

// OPNsenseMeshPreparation binds a read-only native recheck to the exact
// activated program and its durable proof. PolicyRevision is the published
// revision, which can be ahead of this node's last confirmed activation.
type OPNsenseMeshPreparation struct {
	PolicyResourceID string                    `json:"policyResourceId"`
	PolicyRevision   uint64                    `json:"policyRevision"`
	Predecessor      SignedRouteStageReceipt   `json:"predecessor"`
	Prior            OPNsensePolicyPreparation `json:"prior"`
	Probe            *OPNsenseMeshProbe        `json:"probe,omitempty"`
	WithdrawSources  []OPNsensePolicySource    `json:"withdrawSources,omitempty"`
}

// OPNsenseMeshProbe is an exact additional route to check without changing
// PF. The agent resolves the native gateway against its enrolled profile.
type OPNsenseMeshProbe struct {
	Source      OPNsensePolicySource `json:"source"`
	ExitKey     string               `json:"exitKey"`
	ExitDevice  string               `json:"exitDevice"`
	Gateway     netip.Addr           `json:"gateway"`
	Destination netip.Addr           `json:"destination"`
	Protocol    uint8                `json:"protocol"`
	Port        uint16               `json:"port"`
}

func (p OPNsenseMeshProbe) Valid() bool {
	source := p.Source.Source.Addr()
	return inventoryID(p.Source.SubjectID) && opnsenseNativeID.MatchString(p.Source.InterfaceKey) &&
		opnsenseNativeID.MatchString(p.Source.Device) && opnsenseNativeID.MatchString(p.ExitKey) &&
		opnsenseNativeID.MatchString(p.ExitDevice) && p.Source.Device != p.ExitDevice &&
		p.Source.Source.Bits() == source.BitLen() && source.IsGlobalUnicast() && !source.Is4In6() && source.Zone() == "" &&
		p.Destination.IsGlobalUnicast() && !p.Destination.Is4In6() && p.Destination.Zone() == "" &&
		p.Gateway.IsValid() && !p.Gateway.Is4In6() && p.Gateway.Zone() == "" &&
		(p.Gateway.IsGlobalUnicast() || p.Gateway.Is6() && p.Gateway.IsLinkLocalUnicast()) &&
		source != p.Destination && source.BitLen() == p.Destination.BitLen() && source.BitLen() == p.Gateway.BitLen() &&
		(p.Protocol == 6 || p.Protocol == 17)
}

func (p OPNsenseMeshProbe) MatchesEgress(e OPNsensePolicyEgress) bool {
	g := e.Gateway
	return g.InterfaceKey == p.ExitKey && g.Device == p.ExitDevice && g.NextHop == p.Gateway
}

// MatchesRule identifies an installed pass for this exact probe.
func (p OPNsenseMeshProbe) MatchesRule(rule OPNsensePolicyRule) bool {
	return rule.Action == ActionRoute && rule.SubjectID == p.Source.SubjectID &&
		rule.InterfaceKey == p.Source.InterfaceKey && rule.Device == p.Source.Device && rule.Source == p.Source.Source &&
		len(rule.Destinations) == 1 && rule.Destinations[0] == netip.PrefixFrom(p.Destination, p.Destination.BitLen()) &&
		rule.Protocol != nil && *rule.Protocol == p.Protocol &&
		rule.Ports != nil && rule.Ports.First == p.Port && rule.Ports.Last == p.Port &&
		rule.Gateway != nil && p.MatchesEgress(OPNsensePolicyEgress{Gateway: *rule.Gateway})
}

func (p OPNsenseMeshPreparation) ValidFor(scope NodeRecoveryScope) bool {
	if p.PolicyRevision == 0 {
		return inventoryID(scope.TenantID) && inventoryID(scope.NodeID) && inventoryID(scope.NamespaceID) &&
			inventoryID(p.PolicyResourceID) && p.Probe != nil && p.Probe.Valid() &&
			len(p.WithdrawSources) == 0 && reflect.DeepEqual(p.Predecessor, SignedRouteStageReceipt{}) &&
			reflect.DeepEqual(p.Prior, OPNsensePolicyPreparation{})
	}
	active := p.Predecessor.Receipt.Permit
	model := p.Prior.Program.Model
	return inventoryID(p.PolicyResourceID) &&
		active.Valid() && active.Target.Scope == scope && active.Target.Platform == "opnsense" &&
		active.Target.Stage == ActivateIngress && active.Assignment.Release.ResourceID == p.PolicyResourceID &&
		active.Assignment.Release.Revision <= p.PolicyRevision &&
		model.TenantID == scope.TenantID && model.NodeID == scope.NodeID && model.NamespaceID == scope.NamespaceID &&
		(p.Prior.Removal == nil || p.Probe != nil) && p.Prior.DNS == nil && p.Prior.Program.DNS == nil &&
		(p.Probe == nil || len(p.WithdrawSources) == 0 && p.Probe.Valid())
}
