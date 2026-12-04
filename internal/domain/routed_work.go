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
