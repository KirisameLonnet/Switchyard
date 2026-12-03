package domain

const (
	OpenWrtActivationAuthorization   = "openwrt-activation-authorization"
	OpenWrtActivationReauthorization = "openwrt-activation-reauthorization"
	OpenWrtActivationCheckpoint      = "openwrt-activation-checkpoint"
	OpenWrtActivationManagement      = "openwrt-activation-management"
	OpenWrtActivationDeadline        = "openwrt-activation-deadline"
	OpenWrtActivationNative          = "openwrt-activation-native"
)

// The summary is signed with the reason. Platform errors and paths never
// become part of the signed API response.
func OpenWrtActivationFailureSummary(code string) string {
	switch code {
	case OpenWrtActivationAuthorization:
		return "设备无法核对本次下发许可。"
	case OpenWrtActivationReauthorization:
		return "设备执行期间未能再次核对下发许可。"
	case OpenWrtActivationCheckpoint:
		return "设备无法核对上一版的安装记录或本次执行前的核查结果。"
	case OpenWrtActivationManagement:
		return "设备无法核对管理连接。"
	case OpenWrtActivationDeadline:
		return "设备未在许可有效期内完成安装核对。"
	case OpenWrtActivationNative:
		return "设备未能应用或核对防火墙规则和路由。"
	default:
		return ""
	}
}
