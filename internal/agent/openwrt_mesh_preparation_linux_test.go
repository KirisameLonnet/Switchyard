//go:build linux

package agent

import (
	"testing"

	"switchyard/internal/domain"
)

func TestOpenWrtMeshTerminalUsesNewExitAfterLocalLeases(t *testing.T) {
	var leases [3]domain.OpenWrtPolicyRouteLease
	leases[0].Path.Native.Egress = "tun0"
	leases[1].Path.Native.Egress = "tun2"
	leases[2].Path.Native.Egress = "tun1"
	if !openWrtMeshTerminalUsesExit(leases[:], 1, "tun2") {
		t.Fatal("the new terminal must be checked against its own egress lease")
	}
	if openWrtMeshTerminalUsesExit(leases[:], 1, "tun0") ||
		openWrtMeshTerminalUsesExit(leases[:], 1, "tun1") ||
		openWrtMeshTerminalUsesExit(leases[:], 3, "tun2") ||
		!openWrtMeshTerminalUsesExit(leases[1:], 0, "tun2") {
		t.Fatal("the terminal check must require the selected lease and retain first-install validation")
	}
}
