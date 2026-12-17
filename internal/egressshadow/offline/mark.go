package offline

import (
	"encoding/json"
	"fmt"
)

// The types below read the part of `nft -j list ruleset` the mark derivation
// needs: rules whose match names a device and whose mangle sets meta mark.

type nftDocument struct {
	Nftables []struct {
		Rule *nftRule `json:"rule"`
	} `json:"nftables"`
}

type nftRule struct {
	Family string     `json:"family"`
	Table  string     `json:"table"`
	Chain  string     `json:"chain"`
	Expr   []nftEntry `json:"expr"`
}

type nftEntry struct {
	Match  *nftMatch  `json:"match,omitempty"`
	Mangle *nftMangle `json:"mangle,omitempty"`
}

type nftMatch struct {
	Op    string          `json:"op"`
	Left  nftSelector     `json:"left"`
	Right json.RawMessage `json:"right"`
}

type nftSelector struct {
	Meta *struct {
		Key string `json:"key"`
	} `json:"meta,omitempty"`
}

type nftMangle struct {
	Key   nftSelector     `json:"key"`
	Value json.RawMessage `json:"value"`
}

// MarkForDevice returns the mark the exported ruleset sets for traffic whose
// ingress or egress is the device, like the live probe does. It differs in one
// direction only, toward caution: a rule that selects the device and assigns
// meta mark with a value this reader cannot evaluate (an expression such as
// "mark and 0xff or 0x100") is an error here, where evaluating it as "no mark"
// would silently claim the unmarked path.
func MarkForDevice(ruleset []byte, device string) (uint32, error) {
	if device == "" || len(ruleset) == 0 {
		return 0, ErrOffline
	}
	var document nftDocument
	if json.Unmarshal(ruleset, &document) != nil {
		return 0, fmt.Errorf("%w: nft ruleset is not valid JSON", ErrOffline)
	}
	found := map[uint32]bool{}
	for _, object := range document.Nftables {
		rule := object.Rule
		if rule == nil || rule.Family == "" || rule.Table == "" || !matchesDevice(rule.Expr, device) {
			continue
		}
		for _, entry := range rule.Expr {
			if entry.Mangle == nil || entry.Mangle.Key.Meta == nil || entry.Mangle.Key.Meta.Key != "mark" {
				continue
			}
			var mark uint32
			if json.Unmarshal(entry.Mangle.Value, &mark) != nil {
				return 0, fmt.Errorf("%w: rule in %s %s %s sets a mark by expression for %s", ErrOffline,
					rule.Family, rule.Table, rule.Chain, device)
			}
			found[mark] = true
		}
	}
	switch len(found) {
	case 0:
		return 0, nil
	case 1:
		for mark := range found {
			return mark, nil
		}
	}
	return 0, fmt.Errorf("%w: several marks for %s", ErrOffline, device)
}

func matchesDevice(entries []nftEntry, device string) bool {
	for _, entry := range entries {
		if entry.Match == nil || entry.Match.Op != "==" || entry.Match.Left.Meta == nil {
			continue
		}
		switch entry.Match.Left.Meta.Key {
		case "iifname", "oifname", "iif", "oif":
		default:
			continue
		}
		var single string
		if json.Unmarshal(entry.Match.Right, &single) == nil {
			if single == device {
				return true
			}
			continue
		}
		var many []string
		if json.Unmarshal(entry.Match.Right, &many) == nil {
			for _, name := range many {
				if name == device {
					return true
				}
			}
		}
	}
	return false
}
