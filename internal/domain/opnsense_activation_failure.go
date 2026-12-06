package domain

import (
	"fmt"
	"regexp"
)

const (
	OPNsenseActivationScopedRule  = "opnsense-activation-scoped-rule"
	OPNsenseActivationActivePF    = "opnsense-activation-active-pf"
	OPNsenseActivationDeadline    = "opnsense-activation-deadline"
	OPNsenseActivationManagement  = "opnsense-activation-management"
	OPNsenseActivationCheckpoint  = "opnsense-activation-checkpoint"
	OPNsenseActivationInterrupted = "opnsense-activation-interrupted"
	OPNsenseActivationNative      = "opnsense-activation-native"
)

type PFCommandDiagnostic struct {
	Millis uint32
	Result string
	Stderr string
}

// PFReadbackDiagnostics covers the status, root and expanded rules reads in
// order. The signed summary contains only a bounded duration and categories.
type PFReadbackDiagnostics [3]PFCommandDiagnostic

const pfCommandDiagnosticPattern = `(0|[1-9][0-9]{0,5})ms/(ok|exit|timeout|canceled|unexpected-output)/(empty|permission|device-busy|unavailable|invalid|other)`

var pfReadbackSummary = regexp.MustCompile(`^ info=(?:` + pfCommandDiagnosticPattern +
	`|未运行) root=(?:` + pfCommandDiagnosticPattern + `|未运行) expanded=(?:` +
	pfCommandDiagnosticPattern + `|未运行)$`)

func (d PFReadbackDiagnostics) String() string {
	parts := [3]string{}
	for i, sample := range d {
		parts[i] = "未运行"
		if sample.Result != "" {
			parts[i] = fmt.Sprintf("%dms/%s/%s", min(sample.Millis, 999999), sample.Result, sample.Stderr)
		}
	}
	return fmt.Sprintf(" info=%s root=%s expanded=%s", parts[0], parts[1], parts[2])
}

func OPNsenseActivationFailureSummary(code string) string {
	switch code {
	case OPNsenseActivationScopedRule:
		return "节点上的受管规则与预期不一致，请核对该节点的防火墙配置后重试。"
	case OPNsenseActivationActivePF:
		return "节点未能读取当前生效的防火墙规则，请检查 OPNsense 防火墙状态。"
	case OPNsenseActivationDeadline:
		return "节点未能在有效期内完成安装核对，请检查节点是否在线、负载是否过高后重试。"
	case OPNsenseActivationManagement:
		return "节点未能连通管理连接，请检查节点的网络与管理地址后重试。"
	case OPNsenseActivationCheckpoint:
		return "节点未能校验本次下发授权或安装前置状态，请检查节点连接后重试。"
	case OPNsenseActivationInterrupted:
		return "节点在规则切换完成前中断，恢复后已自动保持上一版本规则生效。"
	case OPNsenseActivationNative:
		return "节点未能应用或核对防火墙规则与路由，请检查节点防火墙状态后重试。"
	default:
		return ""
	}
}

// ValidActivationFailureSummary prevents arbitrary native stderr from
// passing through the signed receipt or the authorized Work response.
func ValidActivationFailureSummary(platform, code, summary string) bool {
	if platform == "" || platform == "openwrt" {
		if expected := OpenWrtActivationFailureSummary(code); expected != "" {
			return summary == expected
		}
	}
	if platform == "" || platform == "opnsense" {
		expected := OPNsenseActivationFailureSummary(code)
		if expected == "" {
			return false
		}
		if summary == expected {
			return true
		}
		return code == OPNsenseActivationActivePF && len(summary) > len(expected) &&
			summary[:len(expected)] == expected && pfReadbackSummary.MatchString(summary[len(expected):])
	}
	return false
}
