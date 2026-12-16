//go:build freebsd

package opnsense

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"reflect"
	"slices"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// ErrPolicySelector reports that a local selector switch could not be proven
// against this appliance's native model.
var ErrPolicySelector = errors.New("OPNsense policy selector switch was not applied or verified")

// SetPolicySelector enables exactly one approved candidate of one published
// group. Every candidate row is already installed by the version, so a switch
// is one vendor-model write plus one filter reload: no recompile, no new UUID,
// and no egress outside the approved set. It returns the program the appliance
// now holds, which the caller records as an authorized local selection.
func SetPolicySelector(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation,
	authorized map[string]domain.SelectorPosition, selectorID string, position domain.SelectorPosition,
) (domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	if ctx == nil || lock == nil || !compiler.ValidOPNsensePolicyPreparation(p) {
		return empty, ErrPolicySelector
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return empty, err
	}
	before, err := policyModel(ctx, lock, policyModelRequest{Operation: "read", Program: p.Program})
	if err != nil || before.ExternalDigest != p.ExternalModelDigest {
		return empty, errors.Join(ErrPolicySelector, err)
	}
	current, expected, ok := compiler.MergeOPNsenseAuthorizedSelection(p.Program, before.Rows, authorized)
	if !ok || !reflect.DeepEqual(current, expected) {
		return empty, ErrPolicySelector
	}
	switched, err := compiler.SelectOPNsensePolicyPosition(current, selectorID, position)
	if err != nil {
		return empty, errors.Join(ErrPolicySelector, err)
	}
	if reflect.DeepEqual(current, switched) {
		_, err := policyActiveRules(ctx, current)
		return current, err
	}
	written, err := policyModel(ctx, lock, policyModelRequest{Operation: "write", Program: switched,
		Rows: compiler.OPNsensePolicyRows(switched), ExternalDigest: before.ExternalDigest, Allowed: []string{before.GroupDigest}})
	if err != nil || written.ExternalDigest != before.ExternalDigest {
		return empty, errors.Join(ErrPolicySelector, err)
	}
	if err := syncNativeConfig(); err != nil {
		return empty, errors.Join(ErrPolicySelector, err)
	}
	if err := ReloadGatewayPF(ctx, lock); err != nil {
		return empty, errors.Join(ErrPolicySelector, err)
	}
	if _, err := policyActiveRules(ctx, switched); err != nil {
		// Restore the exact prior enablement, including earlier switches in
		// other groups. Compare the just-written digest to reject a race.
		_, restoreErr := policyModel(ctx, lock, policyModelRequest{Operation: "write", Program: current,
			Rows: compiler.OPNsensePolicyRows(current), ExternalDigest: before.ExternalDigest, Allowed: []string{written.GroupDigest}})
		if restoreErr == nil {
			restoreErr = syncNativeConfig()
			if restoreErr == nil {
				restoreErr = ReloadGatewayPF(ctx, lock)
			}
		}
		return empty, errors.Join(ErrPolicySelector, err, restoreErr)
	}
	return switched, nil
}

// selectorPositionOfRows maps the enabled owned row of one group back to its
// approved position. More than one enabled row, or none, is a hard failure.
func selectorPositionOfRows(rows []string, program domain.OPNsensePolicyProgram, selectorID string) (domain.SelectorPosition, error) {
	var enabled []string
	for _, raw := range rows {
		var row struct {
			UUID    string `xml:"uuid,attr"`
			Enabled string `xml:"enabled"`
		}
		if xml.Unmarshal([]byte(raw), &row) != nil || row.UUID == "" {
			return 0, ErrPolicySelector
		}
		enabled = append(enabled, row.UUID+"\x00"+row.Enabled)
	}
	position := domain.SelectorPosition(0)
	found := false
	for _, rule := range program.Rules {
		if rule.SelectorID != selectorID || rule.CandidatePosition == nil {
			continue
		}
		want := rule.UUID + "\x00" + "1"
		if slices.ContainsFunc(enabled, func(row string) bool { return row == want }) {
			if found {
				return 0, ErrPolicySelector
			}
			position, found = domain.SelectorPosition(*rule.CandidatePosition), true
		}
	}
	if !found {
		return 0, ErrPolicySelector
	}
	return position, nil
}

// ObservePolicySelector reports the currently enabled approved position.
func ObservePolicySelector(ctx context.Context, lock *os.File, program domain.OPNsensePolicyProgram,
	selectorID string,
) (domain.SelectorPosition, error) {
	if ctx == nil || lock == nil {
		return 0, ErrPolicySelector
	}
	if _, ok := compiler.SelectorGroupOfOPNsense(program, selectorID); !ok {
		return 0, ErrPolicySelector
	}
	current, err := policyModel(ctx, lock, policyModelRequest{Operation: "read", Program: program})
	if err != nil || len(current.Rows) == 0 {
		return 0, errors.Join(ErrPolicySelector, err)
	}
	return selectorPositionOfRows(current.Rows, program, selectorID)
}
