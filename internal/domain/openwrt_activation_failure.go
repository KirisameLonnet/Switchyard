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
		return "节点未能校验本次下发授权，请检查节点连接后重试。"
	case OpenWrtActivationReauthorization:
		return "节点在执行期间未能再次确认下发授权，请检查节点连接后重试。"
	case OpenWrtActivationCheckpoint:
		return "节点缺少上一版本的安装记录或执行前的核查结果，请重新核对该节点配置。"
	case OpenWrtActivationManagement:
		return "节点未能连通管理连接，请检查节点的网络与管理地址后重试。"
	case OpenWrtActivationDeadline:
		return "节点未能在有效期内完成安装核对，请检查节点是否在线、负载是否过高后重试。"
	case OpenWrtActivationNative:
		return "节点未能应用或核对防火墙规则与路由，请检查节点防火墙状态后重试。"
	default:
		return ""
	}
}
