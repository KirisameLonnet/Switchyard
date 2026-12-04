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
		return "设备上的受管规则配置与预期不一致。"
	case OPNsenseActivationActivePF:
		return "设备未能核对正在生效的 PF 规则。"
	case OPNsenseActivationDeadline:
		return "设备未在许可有效期内完成安装核对。"
	case OPNsenseActivationManagement:
		return "设备无法核对管理连接。"
	case OPNsenseActivationCheckpoint:
		return "设备无法核对下发许可或本次安装的前置状态。"
	case OPNsenseActivationInterrupted:
		return "设备在入口激活完成前中断，恢复后已核对前一版本的原生规则。"
	case OPNsenseActivationNative:
		return "设备未能应用或核对防火墙规则和路由。"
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
