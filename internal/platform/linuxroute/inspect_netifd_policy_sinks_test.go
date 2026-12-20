//go:build linux

package linuxroute

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"switchyard/internal/inventory"
)

func uint32Ptr(v uint32) *uint32 { return &v }

func hashNetifdStateForTest(t *testing.T, interfaces []inventory.LocalInterfaceObservation, rules []inventory.LinuxRuleObservation, ownedSinks []NetifdOwnedSink) string {
	t.Helper()
	fi, fr := filterNetifdPolicyStateForSinks(interfaces, rules, ownedSinks)
	state := netifdPolicyState{
		Rules:      fr,
		Interfaces: fi,
		Forward:    []inventory.LocalRoute{},
		Reply:      []inventory.LocalRoute{},
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestFilterNetifdPolicyStateForSinks(t *testing.T) {
	sink := NetifdOwnedSink{Device: "swysink", Table: 200, Priority: 90}
	baseIfaces := []inventory.LocalInterfaceObservation{
		{Name: "br-lan", IfIndex: 2, MTU: 1500, AdminUp: true, RunningFlag: true},
		{Name: "tun4", IfIndex: 3, MTU: 1420, AdminUp: true, RunningFlag: true},
	}
	baseRules := []inventory.LinuxRuleObservation{
		{Family: "ipv4", Priority: uint32Ptr(84), Action: "lookup", Table: uint32Ptr(10004), MarkValue: uint32Ptr(0x10000), MarkMask: uint32Ptr(0xff0000)},
		{Family: "ipv4", Priority: uint32Ptr(32766), Action: "lookup", Table: uint32Ptr(254)},
	}
	sinkIface := inventory.LocalInterfaceObservation{Name: "swysink", IfIndex: 9, MTU: 1500, AdminUp: true, RunningFlag: true}
	sinkRule := inventory.LinuxRuleObservation{
		Family:    "ipv4",
		Priority:  uint32Ptr(90),
		Action:    "lookup",
		Table:     uint32Ptr(200),
		MarkValue: uint32Ptr(0x40000),
		MarkMask:  uint32Ptr(0xff0000),
	}

	baseDigest := hashNetifdStateForTest(t, baseIfaces, baseRules, []NetifdOwnedSink{sink})
	withSinkIfaces := append(append([]inventory.LocalInterfaceObservation{}, baseIfaces...), sinkIface)
	withSinkRules := append(append([]inventory.LinuxRuleObservation{}, baseRules...), sinkRule)
	withSinkDigest := hashNetifdStateForTest(t, withSinkIfaces, withSinkRules, []NetifdOwnedSink{sink})
	if baseDigest != withSinkDigest {
		t.Fatalf("digest changed after adding declared sink: base=%s withSink=%s", baseDigest, withSinkDigest)
	}

	// Without ownedSinks declaration, the sink must still alter the digest.
	unfilteredBase := hashNetifdStateForTest(t, baseIfaces, baseRules, nil)
	unfilteredWithSink := hashNetifdStateForTest(t, withSinkIfaces, withSinkRules, nil)
	if unfilteredBase == unfilteredWithSink {
		t.Fatal("expected unfiltered digest to change when sink interface/rule is added")
	}

	// Foreign interface must still change the digest.
	withForeignIface := append(append([]inventory.LocalInterfaceObservation{}, withSinkIfaces...),
		inventory.LocalInterfaceObservation{Name: "dummy99", IfIndex: 10, MTU: 1500, AdminUp: true, RunningFlag: true})
	if hashNetifdStateForTest(t, withForeignIface, withSinkRules, []NetifdOwnedSink{sink}) == baseDigest {
		t.Fatal("foreign interface was unexpectedly filtered out of digest")
	}

	// Same-priority rule pointing to a different table must remain in digest.
	diffTableRule := inventory.LinuxRuleObservation{
		Family:    "ipv4",
		Priority:  uint32Ptr(90),
		Action:    "lookup",
		Table:     uint32Ptr(201),
		MarkValue: uint32Ptr(0x40000),
		MarkMask:  uint32Ptr(0xff0000),
	}
	if hashNetifdStateForTest(t, withSinkIfaces, append(append([]inventory.LinuxRuleObservation{}, withSinkRules...), diffTableRule), []NetifdOwnedSink{sink}) == baseDigest {
		t.Fatal("same-priority rule for different table was unexpectedly filtered out of digest")
	}

	// Same-priority rule without fwmark must remain in digest.
	unmarkedRule := inventory.LinuxRuleObservation{
		Family:   "ipv4",
		Priority: uint32Ptr(90),
		Action:   "lookup",
		Table:    uint32Ptr(200),
	}
	if hashNetifdStateForTest(t, withSinkIfaces, append(append([]inventory.LinuxRuleObservation{}, withSinkRules...), unmarkedRule), []NetifdOwnedSink{sink}) == baseDigest {
		t.Fatal("same-priority unmarked rule was unexpectedly filtered out of digest")
	}

	// Same-priority rule with zero mark value or zero mask must remain in digest.
	zeroMarkRule := inventory.LinuxRuleObservation{
		Family:    "ipv4",
		Priority:  uint32Ptr(90),
		Action:    "lookup",
		Table:     uint32Ptr(200),
		MarkValue: uint32Ptr(0),
		MarkMask:  uint32Ptr(0xff0000),
	}
	if hashNetifdStateForTest(t, withSinkIfaces, append(append([]inventory.LinuxRuleObservation{}, withSinkRules...), zeroMarkRule), []NetifdOwnedSink{sink}) == baseDigest {
		t.Fatal("same-priority zero-mark rule was unexpectedly filtered out of digest")
	}
	zeroMaskRule := inventory.LinuxRuleObservation{
		Family:    "ipv4",
		Priority:  uint32Ptr(90),
		Action:    "lookup",
		Table:     uint32Ptr(200),
		MarkValue: uint32Ptr(0x40000),
		MarkMask:  uint32Ptr(0),
	}
	if hashNetifdStateForTest(t, withSinkIfaces, append(append([]inventory.LinuxRuleObservation{}, withSinkRules...), zeroMaskRule), []NetifdOwnedSink{sink}) == baseDigest {
		t.Fatal("same-priority zero-mask rule was unexpectedly filtered out of digest")
	}

	// IPv6 rule or non-lookup rule at same priority/table with mark must remain in digest.
	ipv6Rule := inventory.LinuxRuleObservation{
		Family:    "ipv6",
		Priority:  uint32Ptr(90),
		Action:    "lookup",
		Table:     uint32Ptr(200),
		MarkValue: uint32Ptr(0x40000),
		MarkMask:  uint32Ptr(0xff0000),
	}
	if hashNetifdStateForTest(t, withSinkIfaces, append(append([]inventory.LinuxRuleObservation{}, withSinkRules...), ipv6Rule), []NetifdOwnedSink{sink}) == baseDigest {
		t.Fatal("ipv6 rule was unexpectedly filtered out of digest")
	}
	unreachableRule := inventory.LinuxRuleObservation{
		Family:    "ipv4",
		Priority:  uint32Ptr(90),
		Action:    "unreachable",
		Table:     uint32Ptr(200),
		MarkValue: uint32Ptr(0x40000),
		MarkMask:  uint32Ptr(0xff0000),
	}
	if hashNetifdStateForTest(t, withSinkIfaces, append(append([]inventory.LinuxRuleObservation{}, withSinkRules...), unreachableRule), []NetifdOwnedSink{sink}) == baseDigest {
		t.Fatal("non-lookup rule was unexpectedly filtered out of digest")
	}

	// Empty device entry in ownedSinks must not drop an empty-named interface.
	emptySink := NetifdOwnedSink{Device: "", Table: 0, Priority: 90}
	ifacesWithEmpty := append(append([]inventory.LocalInterfaceObservation{}, baseIfaces...),
		inventory.LocalInterfaceObservation{Name: "", IfIndex: 11, MTU: 1500})
	if hashNetifdStateForTest(t, ifacesWithEmpty, baseRules, []NetifdOwnedSink{emptySink}) ==
		hashNetifdStateForTest(t, baseIfaces, baseRules, []NetifdOwnedSink{emptySink}) {
		t.Fatal("empty sink device unexpectedly filtered out empty interface name")
	}
}
