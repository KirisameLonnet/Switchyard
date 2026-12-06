package domain

import (
	"math"
	"net/netip"
)

const PolicyPreparationOpenWrtForwarding = "openwrt-forwarding-zone-unavailable"
const PolicyPreparationOpenWrtSourceOccupied = "ownership-conflict"

const (
	OpenWrtTerminalCheckpoint = "openwrt-terminal-checkpoint"
	OpenWrtTerminalInterface  = "openwrt-terminal-interface"
	OpenWrtTerminalPeer       = "openwrt-terminal-peer"
	OpenWrtTerminalReturn     = "openwrt-terminal-return-route"
	OpenWrtTerminalProjection = "openwrt-terminal-projection"
	OpenWrtTerminalLease      = "openwrt-terminal-egress-lease"
	OpenWrtTerminalFirewall   = "openwrt-terminal-firewall"
	OpenWrtTerminalManagement = "openwrt-terminal-management"
)

// OpenWrtTerminalFailureSummary intentionally excludes command output,
// interface names and other native data from the signed user diagnostic.
func OpenWrtTerminalFailureSummary(code string) string {
	switch code {
	case OpenWrtTerminalCheckpoint:
		return "出口节点上已安装的规则与上次确认的记录不一致，请核对当前配置后重试。"
	case OpenWrtTerminalInterface:
		return "出口节点无法核实已选隧道和出口接口均在线，请检查接口状态。"
	case OpenWrtTerminalPeer:
		return "出口节点无法核实负责回程的 WireGuard 对端，请检查连接和允许地址。"
	case OpenWrtTerminalReturn:
		return "出口节点查不到经指定隧道的回程路由，请检查路由表。"
	case OpenWrtTerminalProjection:
		return "出口节点无法将这条路径与已登记的规则合成，请核对当前策略。"
	case OpenWrtTerminalLease:
		return "出口节点的实际出口与已确认的接口或路由表不一致，请重新核对出口。"
	case OpenWrtTerminalFirewall:
		return "出口节点的防火墙未通过预检，请检查现有规则及 Switchyard 管理的规则。"
	case OpenWrtTerminalManagement:
		return "无法确认出口节点的管理连接在变更后仍可用，请检查管理路径。"
	default:
		return ""
	}
}

// OpenWrtMeshPreparation is the exact terminal that an already observed
// upstream path requires. The OpenWrt node rechecks it using netifd and fw4.
type OpenWrtMeshPreparation struct {
	SubjectID           string                      `json:"subjectId"`
	EgressID            string                      `json:"egressId"`
	IngressNetwork      string                      `json:"ingressNetwork"`
	EgressNetwork       string                      `json:"egressNetwork"`
	PeerDigest          string                      `json:"peerPublicKeySha256"`
	Source              netip.Addr                  `json:"source"`
	Destination         netip.Addr                  `json:"destination"`
	Gateway             netip.Addr                  `json:"gateway"`
	Table               uint32                      `json:"table"`
	Protocol            uint8                       `json:"protocol"`
	Port                uint16                      `json:"port"`
	MaxPacketBytes      uint32                      `json:"maxPacketBytes,omitempty"`
	VerifyFW4Forwarding bool                        `json:"verifyFw4Forwarding,omitempty"`
	PolicyResourceID    string                      `json:"policyResourceId,omitempty"`
	PolicyRevision      uint64                      `json:"policyRevision,omitempty"`
	Predecessor         *SignedRouteStageReceipt    `json:"predecessor,omitempty"`
	Prior               *OpenWrtPolicyPreparation   `json:"prior,omitempty"`
	PreservePriorRoutes bool                        `json:"preservePriorRoutes,omitempty"`
	WithdrawSources     []MeshDeviceSource          `json:"withdrawSources,omitempty"`
	RetireTerminal      bool                        `json:"retireTerminal,omitempty"`
	PFRetirement        *PFScopeRetirementSuccessor `json:"pfRetirement,omitempty"`
	// Keep the neutral handoff field on the wire. With LocalSources set,
	// the same kind of receipt identifies a still-active local deployment.
	LocalNeutral   *SignedOpenWrtRoutedInstallation `json:"localNeutral,omitempty"`
	SealedTemplate []byte                           `json:"sealedTemplate,omitempty"`
	LocalSources   uint32                           `json:"localSources,omitempty"`
	LocalRoutes    uint32                           `json:"localRoutes,omitempty"`
}

type MeshDeviceSource struct {
	SubjectID string     `json:"subjectId"`
	Address   netip.Addr `json:"address"`
}

func (p OpenWrtMeshPreparation) Valid() bool {
	if p.PolicyResourceID == "" && p.PolicyRevision != 0 ||
		p.PolicyResourceID != "" && (!inventoryID(p.PolicyResourceID) || p.PolicyRevision == math.MaxUint64) ||
		(p.Predecessor != nil) != (p.Prior != nil) {
		return false
	}
	if (p.LocalNeutral != nil) != (len(p.SealedTemplate) != 0) ||
		p.LocalSources != 0 && p.LocalNeutral == nil || p.LocalRoutes != 0 && p.LocalSources == 0 {
		return false
	}
	if p.LocalNeutral != nil {
		i := p.LocalNeutral.Installation
		if p.LocalNeutral.Signature == "" || i.SchemaVersion != OpenWrtPolicyReceiptVersion ||
			i.Permit.Platform != InitialBlockOpenWrtPolicy || i.Permit.TargetRevision == 0 ||
			i.Permit.ReleaseResourceID != EnrolledPolicyTargetResourceID(i.Scope()) || !proofDigest(i.Permit.ArtifactDigest) {
			return false
		}
	}
	if p.Predecessor != nil {
		old := p.Predecessor.Receipt.Permit
		if !old.Valid() || old.Target.Platform != "openwrt" || old.Target.Stage != ActivateIngress ||
			old.Assignment.Release.ResourceID != p.PolicyResourceID || old.Assignment.Release.Revision > p.PolicyRevision {
			return false
		}
	}
	if p.PFRetirement != nil && (p.Predecessor == nil || p.RetireTerminal || !p.PreservePriorRoutes ||
		p.PFRetirement.Peer.Scope != p.Predecessor.Receipt.Permit.Target.Scope ||
		!p.PFRetirement.Protection.Readback.Valid() || !p.PFRetirement.Withdrawal.Readback.Valid()) {
		return false
	}
	if p.RetireTerminal {
		return p.Prior != nil && len(p.WithdrawSources) != 0 && !p.PreservePriorRoutes &&
			p.SubjectID == "" && p.EgressID == "" && p.IngressNetwork == "" && p.EgressNetwork == "" && p.PeerDigest == "" &&
			p.Source == (netip.Addr{}) && p.Destination == (netip.Addr{}) && p.Gateway == (netip.Addr{}) &&
			p.Table == 0 && p.Protocol == 0 && p.Port == 0 && p.MaxPacketBytes == 0 && !p.VerifyFW4Forwarding
	}
	minMTU := uint32(68)
	if p.Source.Is6() {
		minMTU = 1280
	}
	if !inventoryID(p.SubjectID) || !IsRegisteredEgressID(p.EgressID) ||
		!inventoryID(p.IngressNetwork) || !inventoryID(p.EgressNetwork) || p.IngressNetwork == p.EgressNetwork ||
		!proofDigest(p.PeerDigest) || p.Table < 256 || p.Source == p.Destination || p.Protocol != 6 && p.Protocol != 17 ||
		p.MaxPacketBytes != 0 && (p.MaxPacketBytes < minMTU || p.MaxPacketBytes > 65535) {
		return false
	}
	if p.PreservePriorRoutes && p.Prior == nil ||
		len(p.WithdrawSources) != 0 && !p.PreservePriorRoutes {
		return false
	}
	for _, address := range []netip.Addr{p.Source, p.Destination, p.Gateway} {
		if !address.IsGlobalUnicast() || address.Is4In6() || address.Zone() != "" || address.BitLen() != p.Source.BitLen() {
			return false
		}
	}
	return true
}
