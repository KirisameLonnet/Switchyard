//go:build linux

package openwrt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"switchyard/internal/domain"
)

var ErrPolicyTargetOccupied = errors.New("the OpenWrt firewall chain or reserved mark is already in use")

// ObserveBlankPolicyTarget checks both generated and live leased hooks and
// that no active nftables expression writes any of the reserved mark bits.
func ObserveBlankPolicyTarget(ctx context.Context, lease domain.OpenWrtForwardLease, mask uint32) (PolicyAnchor, string, error) {
	var empty PolicyAnchor
	if mask == 0 {
		return empty, "", ErrRoutedLease
	}
	anchor, err := ObservePolicyAnchor(ctx, lease)
	if err != nil {
		return empty, "", err
	}
	chains, err := observeRoutedChains(ctx, lease)
	if err != nil {
		return empty, "", err
	}
	if chains.result.DefinitionsDigest != anchor.Forward.DefinitionsDigest || chains.result.ForwardJumpDigest != anchor.Forward.JumpDigest ||
		chains.result.ClassifierJumpDigest != anchor.ClassifierJumpDigest {
		return empty, "", ErrObservationRace
	}
	if len(chains.forward.Entries) != 2 || len(chains.classifier.Entries) != 2 {
		return empty, "", fmt.Errorf("%w: leased chains contain active rules", ErrPolicyTargetOccupied)
	}
	raw, err := nativeQuery(ctx, "/usr/sbin/nft", "--stateless", "-j", "list", "ruleset")
	if err != nil {
		return empty, "", err
	}
	if err := verifyBlankOpenWrtMarkRules(raw, mask); err != nil {
		return empty, "", err
	}
	return anchor, observationDigest(raw), nil
}

func ObservePolicyTargetLease(ctx context.Context, row domain.OpenWrtPolicyRouteLease) (RoutedLeaseObservation, error) {
	if row.Path.Reply == nil || row.IngressNetwork == "" {
		return RoutedLeaseObservation{}, ErrRoutedReply
	}
	return observeRoutedLease(ctx, row.Path, row.IngressNetwork)
}

func verifyBlankOpenWrtMarkRules(raw []byte, mask uint32) error {
	var ruleset struct {
		Entries []struct {
			Rule *struct {
				Expressions []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &ruleset) != nil || len(ruleset.Entries) < 2 {
		return ErrFW4Lease
	}
	for _, entry := range ruleset.Entries {
		if entry.Rule == nil {
			continue
		}
		for _, expression := range entry.Rule.Expressions {
			if xt, compat := expression["xt"]; compat {
				var statement struct {
					Type string `json:"type"`
					Name string `json:"name"`
				}
				if json.Unmarshal(xt, &statement) != nil || statement.Type == "target" && strings.Contains(strings.ToUpper(statement.Name), "MARK") {
					return fmt.Errorf("%w: an active compatibility target may write packet marks", ErrPolicyTargetOccupied)
				}
			}
			raw, mangle := expression["mangle"]
			if !mangle {
				continue
			}
			var assignment struct {
				Key   json.RawMessage `json:"key"`
				Value json.RawMessage `json:"value"`
			}
			if json.Unmarshal(raw, &assignment) != nil {
				return ErrFW4Lease
			}
			if !isFW4MetaMark(assignment.Key) {
				continue
			}
			bits, known := fw4ModifiedMarkBits(assignment.Value, 0)
			if !known || bits&mask != 0 {
				return fmt.Errorf("%w: an active nftables rule can write reserved mark bits", ErrPolicyTargetOccupied)
			}
		}
	}
	return nil
}

func isFW4MetaMark(raw []byte) bool {
	var selector struct {
		Meta *struct {
			Key string `json:"key"`
		} `json:"meta"`
	}
	return json.Unmarshal(raw, &selector) == nil && selector.Meta != nil && selector.Meta.Key == "mark"
}

// Accept familiar constant AND/OR/XOR writes that are disjoint from the
// reservation. Literal replacement or unknown dynamic writes may affect it.
func fw4ModifiedMarkBits(raw []byte, depth int) (uint32, bool) {
	if depth > 4 {
		return 0, false
	}
	if isFW4MetaMark(raw) {
		return 0, true
	}
	var expression map[string][]json.RawMessage
	if json.Unmarshal(raw, &expression) != nil || len(expression) != 1 {
		return 0, false
	}
	for op, terms := range expression {
		if len(terms) != 2 {
			return 0, false
		}
		prior, known := fw4ModifiedMarkBits(terms[0], depth+1)
		var value uint32
		if !known || len(terms[1]) == 0 || string(terms[1]) == "null" || json.Unmarshal(terms[1], &value) != nil {
			return 0, false
		}
		switch op {
		case "&":
			return prior | ^value, true
		case "|", "^":
			return prior | value, true
		}
	}
	return 0, false
}
