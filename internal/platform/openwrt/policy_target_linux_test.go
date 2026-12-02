//go:build linux

package openwrt

import (
	"errors"
	"testing"
)

func TestOpenWrtBootstrapRejectsReservedOrUnknownMarkWriters(t *testing.T) {
	const before = `{"nftables":[{"metainfo":{}},{"rule":{"expr":[`
	const after = `]}}]}`
	for _, example := range []struct {
		name, statement string
		occupied        bool
	}{
		{"independent mark bits", `{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"meta":{"key":"mark"}},1]}}}`, false},
		{"reserved mark bits", `{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"meta":{"key":"mark"}},65536]}}}`, true},
		{"literal replacement", `{"mangle":{"key":{"meta":{"key":"mark"}},"value":0}}`, true},
		{"connection mark restored dynamically", `{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"ct":{"key":"mark"}}}}`, true},
		{"legacy mark writer", `{"xt":{"type":"target","name":"MARK"}}`, true},
	} {
		t.Run(example.name, func(t *testing.T) {
			err := verifyBlankOpenWrtMarkRules([]byte(before+example.statement+after), 0xff0000)
			if example.occupied && !errors.Is(err, ErrPolicyTargetOccupied) || !example.occupied && err != nil {
				t.Fatalf("bad mark reservation result: %v", err)
			}
		})
	}
}
