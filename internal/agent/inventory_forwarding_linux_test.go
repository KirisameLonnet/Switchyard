package agent

import (
	"testing"

	"switchyard/internal/domain"
	"switchyard/internal/inventory"
)

func TestOwnedMeshRPDBKeepsForeignIngressOutsideReservedSlots(t *testing.T) {
	pool := domain.LinuxMeshPool{TableFirst: 50100, PriorityFirst: 10100, MarkMask: 0xf00, Slots: 8}
	lookup := func(family string, priority, table uint32) inventory.LinuxRuleObservation {
		return inventory.LinuxRuleObservation{Family: family, Action: "lookup", Selector: "any", Priority: &priority, Table: &table}
	}
	base := []inventory.LinuxRuleObservation{
		lookup("ipv4", 0, 255), lookup("ipv4", 32766, 254), lookup("ipv4", 32767, 253),
		lookup("ipv6", 0, 255), lookup("ipv6", 32766, 254),
	}
	rule := lookup("ipv4", 120, 102)
	rule.Selector, rule.IngressInterface = "ingress", "tun2"
	if !ownedMeshRPDB(append(base, rule), pool) {
		t.Fatal("a native ingress lookup outside the pool prevented the proof")
	}
	foreignDefault := rule
	foreignDefault.Priority = new(uint32(32766))
	rules := append([]inventory.LinuxRuleObservation(nil), base...)
	rules[1] = foreignDefault
	if ownedMeshRPDB(rules, pool) {
		t.Fatal("an ingress lookup stood in for the default main lookup")
	}
	rule.Table = new(pool.TableFirst + 1)
	if ownedMeshRPDB(append(base, rule), pool) {
		t.Fatal("a native rule pointed into a reserved table")
	}
	rule.Table, rule.Priority = new(uint32(102)), new(pool.PriorityFirst+1)
	if ownedMeshRPDB(append(base, rule), pool) {
		t.Fatal("a native rule occupied a reserved priority")
	}
}
