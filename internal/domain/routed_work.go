package domain

// RoutedInstallPhase reports durable evidence for a release. A confirmed
// observation proves a recorded installation at a point in time.
type RoutedInstallPhase uint8

const (
	RoutedInstallUnknown RoutedInstallPhase = iota
	RoutedInstallAwaiting
	RoutedInstallPartial
	RoutedInstallConfirmed
	RoutedInstallSuperseded
	RoutedInstallConflicted
)

type RoutedNodeStatus struct {
	NodeID            string
	NamespaceID       string
	Phase             RoutedInstallPhase
	ConfirmedRevision uint64
	ObservedDigest    string
	ConflictReason    string
	NativeHealth      RoleBindingNativeHealth
	NativeObservedAt  string
}

type RoutedStageStatus struct {
	NodeID         string
	NamespaceID    string
	Stage          NativeStage
	State          string
	ObservedAt     string
	FailureCode    string
	FailureSummary string
	FailureAt      string
	WaitingCode    string
}

const (
	RouteStageLocalWindowInsufficient      = "route-stage-local-observation-window-insufficient"
	RouteStageProtectionWindowInsufficient = "route-stage-native-protection-window-insufficient"
)

func RouteStageWaitingMessage(code string) string {
	switch code {
	case RouteStageLocalWindowInsufficient:
		return "等待设备重新核对本机转发条件"
	case RouteStageProtectionWindowInsufficient:
		return "等待设备重新建立入口保护"
	}
	return PFContinuationMessage(PFContinuationReason(code))
}

// PFContinuationMessage maps only recognized reasons to public diagnostics.
func PFContinuationMessage(reason PFContinuationReason) string {
	switch reason {
	case ErrPFContinuationCapability:
		return "请更新 OPNsense 节点代理，并等待它上报续代能力。"
	case ErrPFRetainedMeshChanged:
		return "无法确认跨站路径可以原样保留，请刷新策略后重新预览。"
	case ErrPFContinuationInactive:
		return "请等待 OPNsense 确认当前跨站配置，再重试。"
	case ErrPFContinuationScopeRetired:
		return "此 OPNsense 作用域已退役。更换设备后请注册新节点，再重新绑定并发布。"
	case ErrPFRetainedPeerNotReady:
		return "请等待跨站对端重新确认转发状态，再重试。"
	case ErrPFPeerRefreshTimeout:
		return "跨站对端未及时确认转发状态，请检查 OpenWrt 节点连接。"
	default:
		return ""
	}
}

type RoutedWorkStatus struct {
	Phase           RoutedInstallPhase
	DesiredRevision uint64
	Nodes           []RoutedNodeStatus
	Stages          []RoutedStageStatus
}
