package domain

const (
	OpenWrtTargetReservations = "openwrt-target-reservations"
	OpenWrtTargetIngress      = "openwrt-target-ingress"
	OpenWrtTargetIPv6Neighbor = "openwrt-target-ipv6-neighbor"
	OpenWrtTargetRouteLease   = "openwrt-target-route-lease"
	OpenWrtTargetFirewall     = "openwrt-target-firewall"
	OpenWrtTargetManagement   = "openwrt-target-management"
	OpenWrtTargetChanged      = "openwrt-target-native-changed"
	OpenWrtTargetCheckpoint   = "openwrt-target-checkpoint"
)

func OpenWrtTargetFailureSummary(code string) string {
	switch code {
	case OpenWrtTargetReservations:
		return "无法核对设备预留的防火墙和路由配置。"
	case OpenWrtTargetIngress:
		return "无法核对局域网接入接口和已发现的设备。"
	case OpenWrtTargetIPv6Neighbor:
		return "无法核对局域网设备的 IPv6 邻居和回程。"
	case OpenWrtTargetRouteLease:
		return "至少一个预留出口未通过路由核对，请检查出口链路、路由表和下一跳。"
	case OpenWrtTargetFirewall:
		return "无法核对预留的防火墙规则和标记。"
	case OpenWrtTargetManagement:
		return "无法核对设备的管理连接。"
	case OpenWrtTargetChanged:
		return "设备配置在核对期间发生变化，请重新核对。"
	case OpenWrtTargetCheckpoint:
		return "无法保存或验证设备配置的核对记录。"
	default:
		return ""
	}
}
