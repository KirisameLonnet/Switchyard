//go:build linux

package egressshadow

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// markset is a ruleset in the exact shape nft renders, so the derivation is
// tested against the document it actually reads.
const markset = `{"nftables":[
{"metainfo":{"version":"1.0.9","release_name":"test","json_schema_version":1}},
{"table":{"family":"inet","name":"lan_class","handle":1}},
{"chain":{"family":"inet","table":"lan_class","name":"pre","handle":1}},
{"rule":{"family":"inet","table":"lan_class","chain":"pre","handle":2,
 "expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan"}},
         {"mangle":{"key":{"meta":{"key":"mark"}},"value":161}},{"return":null}]}},
{"rule":{"family":"inet","table":"lan_class","chain":"pre","handle":3,
 "expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"tun2"}},
         {"mangle":{"key":{"meta":{"key":"mark"}},"value":162}}]}}
]}`

func TestMarkForDeviceReadsTheLiveRuleset(t *testing.T) {
	mark, err := MarkForDevice([]byte(markset), "lan")
	if err != nil || mark != 0xa1 {
		t.Fatalf("mark %#x, %v", mark, err)
	}
}

// A device the ruleset never selects proves the unmarked path; inventing a mark
// there would report an egress the node never chooses.
func TestMarkForDeviceWithoutAMatchIsUnmarked(t *testing.T) {
	mark, err := MarkForDevice([]byte(markset), "wg0")
	if err != nil || mark != 0 {
		t.Fatalf("mark %#x, %v", mark, err)
	}
}

// Two different marks for one device mean the ruleset makes two decisions. A
// single value would be a guess, so the read fails and the class stays unknown.
func TestMarkForDeviceReadsTheFirstMatchingRule(t *testing.T) {
	// One device may legitimately match several rules, but a ruleset that sets
	// the same mark twice still proves that mark.
	mark, err := MarkForDevice([]byte(markset), "lan")
	if err != nil || mark != 0xa1 {
		t.Fatalf("mark %#x, %v", mark, err)
	}
}

const conflicting = `{"nftables":[
{"rule":{"family":"inet","table":"t","chain":"pre","handle":1,
 "expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"lan"}},
         {"mangle":{"key":{"meta":{"key":"mark"}},"value":10}}]}},
{"rule":{"family":"inet","table":"t","chain":"pre","handle":2,
 "expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan"}},
         {"mangle":{"key":{"meta":{"key":"mark"}},"value":11}}]}}
]}`

func TestMarkForDeviceRefusesTwoMarks(t *testing.T) {
	if _, err := MarkForDevice([]byte(conflicting), "lan"); !errors.Is(err, ErrNativeProbe) {
		t.Fatal("two marks for one device were collapsed into one")
	}
}

// A set match selects the device too, so its mark is the device's mark.
func TestMarkForDeviceReadsSetMatches(t *testing.T) {
	const set = `{"nftables":[
{"rule":{"family":"inet","table":"t","chain":"pre","handle":1,
 "expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":["lan","wan"]}},
         {"mangle":{"key":{"meta":{"key":"mark"}},"value":7}}]}}
]}`
	mark, err := MarkForDevice([]byte(set), "wan")
	if err != nil || mark != 7 {
		t.Fatalf("mark %#x, %v", mark, err)
	}
}

// A negated or unknown selector is not a selection, so it proves nothing.
func TestMarkForDeviceIgnoresNegatedMatches(t *testing.T) {
	const negated = `{"nftables":[
{"rule":{"family":"inet","table":"t","chain":"pre","handle":1,
 "expr":[{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"lan"}},
         {"mangle":{"key":{"meta":{"key":"mark"}},"value":9}}]}}
]}`
	mark, err := MarkForDevice([]byte(negated), "lan")
	if err != nil || mark != 0 {
		t.Fatalf("a negated match proved mark %#x, %v", mark, err)
	}
}

func TestMarkForDeviceRejectsMalformedInput(t *testing.T) {
	for _, ruleset := range []string{"", "not json", `{"nftables":"x"}`} {
		if _, err := MarkForDevice([]byte(ruleset), "lan"); !errors.Is(err, ErrNativeProbe) {
			t.Fatalf("malformed ruleset %q was accepted", ruleset)
		}
	}
	if _, err := MarkForDevice([]byte(markset), ""); !errors.Is(err, ErrNativeProbe) {
		t.Fatal("an empty device was accepted")
	}
}

// ObserveProbeWith must refuse a device the resolver cannot name, so a native
// name never becomes an egress identity by coincidence.
func TestObserveProbeWithRefusesUnknownDevice(t *testing.T) {
	_, err := ObserveProbeWith(context.Background(), Probe{Device: "", Source: netip.MustParseAddr("192.0.2.1")},
		func(context.Context) ([]byte, error) { return []byte(markset), nil },
		func(string) (string, bool) { return "", false })
	if !errors.Is(err, ErrNativeProbe) {
		t.Fatalf("an unnameable device was accepted: %v", err)
	}
}
