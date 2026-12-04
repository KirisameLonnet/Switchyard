package compiler

import (
	"encoding/json"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

// BindPFContinuationProtection records the result of deterministic protection
// derivation. The caller still verifies the inputs against both releases.
func BindPFContinuationProtection(mesh domain.OPNsensePolicyProgram, previous, next *domain.OPNsensePolicyProgram,
) (*domain.PFContinuationProtection, error) {
	input := &domain.PFContinuationProtection{Mesh: mesh, PreviousLocal: previous, NextLocal: next}
	_, _, digest, err := derivePFContinuationProtection(*input)
	if err != nil {
		return nil, err
	}
	input.ProgramDigest = digest
	return input, nil
}

// PFContinuationProtectionPrograms recomputes the native protection and the
// exact sources eligible for state cleanup. It runs at preparation, execution,
// observation and journal recovery.
func PFContinuationProtectionPrograms(prep domain.OPNsensePolicyPreparation,
) (domain.OPNsensePolicyProgram, domain.OPNsensePolicyProgram, error) {
	var empty domain.OPNsensePolicyProgram
	input := prep.ContinuationProtection
	if input == nil || prep.Removal != nil || prep.WithdrawFrom != nil || prep.MeshLocal != nil || prep.StagedLocal != nil {
		return empty, empty, domain.ErrPFRetainedMeshChanged
	}
	next, err := ComposePFLocalProgram(input.Mesh, input.NextLocal)
	if err != nil || !reflect.DeepEqual(next, prep.Program) {
		return empty, empty, domain.ErrPFRetainedMeshChanged
	}
	protected, affected, digest, err := derivePFContinuationProtection(*input)
	if err != nil || digest != input.ProgramDigest {
		return empty, empty, domain.ErrPFRetainedMeshChanged
	}
	return protected, affected, nil
}

func derivePFContinuationProtection(input domain.PFContinuationProtection,
) (domain.OPNsensePolicyProgram, domain.OPNsensePolicyProgram, string, error) {
	var empty domain.OPNsensePolicyProgram
	for _, local := range []*domain.OPNsensePolicyProgram{input.PreviousLocal, input.NextLocal} {
		if _, err := ComposePFLocalProgram(input.Mesh, local); err != nil {
			return empty, empty, "", domain.ErrPFRetainedMeshChanged
		}
	}
	var unchanged *domain.OPNsensePolicyProgram
	if next := input.NextLocal; next != nil {
		keep := *next
		keep.Model.Sources = nil
		keep.Rules = nil
		for _, source := range next.Model.Sources {
			if samePFLocalSourceRules(source, input.PreviousLocal, *next) {
				keep.Model.Sources = append(keep.Model.Sources, source)
			}
		}
		for _, rule := range next.Rules {
			if isOPNsenseLocalRule(keep, rule) {
				keep.Rules = append(keep.Rules, rule)
			}
		}
		if len(keep.Model.Sources) != 0 {
			unchanged = &keep
		}
	}

	affected := domain.OPNsensePolicyProgram{SchemaVersion: domain.OPNsensePolicyVersion, Model: input.Mesh.Model}
	affected.Model.Sources, affected.Model.Egresses = nil, nil
	for _, local := range []*domain.OPNsensePolicyProgram{input.NextLocal, input.PreviousLocal} {
		if local == nil {
			continue
		}
		for _, source := range local.Model.Sources {
			if unchanged != nil && slices.Contains(unchanged.Model.Sources, source) {
				continue
			}
			// State cleanup uses source addresses, with no interface selector.
			if slices.ContainsFunc(input.Mesh.Model.Sources, func(mesh domain.OPNsensePolicySource) bool {
				return mesh.Source.Overlaps(source.Source)
			}) {
				return empty, empty, "", domain.ErrPFRetainedMeshChanged
			}
			if !slices.ContainsFunc(affected.Model.Sources, func(known domain.OPNsensePolicySource) bool {
				return known.Source == source.Source && known.Device == source.Device
			}) {
				affected.Model.Sources = append(affected.Model.Sources, source)
			}
		}
	}

	protected, err := ComposePFLocalProgram(input.Mesh, unchanged)
	if err != nil {
		return empty, empty, "", domain.ErrPFRetainedMeshChanged
	}
	if len(affected.Model.Sources) != 0 {
		block, err := OPNsensePolicyBlockingProgram(affected)
		if err != nil {
			return empty, empty, "", domain.ErrPFRetainedMeshChanged
		}
		protect, err := ComposePFLocalProgram(protected, &block)
		if err != nil {
			return empty, empty, "", domain.ErrPFRetainedMeshChanged
		}
		protected = protect
	}
	raw, err := json.Marshal(struct {
		Protected domain.OPNsensePolicyProgram
		Sources   []domain.OPNsensePolicySource
	}{protected, affected.Model.Sources})
	if err != nil {
		return empty, empty, "", domain.ErrPFRetainedMeshChanged
	}
	return protected, affected, policyDigest(append([]byte("switchyard.pf-continuation-protection.v1\x00"), raw...)), nil
}

func samePFLocalSourceRules(source domain.OPNsensePolicySource, previous *domain.OPNsensePolicyProgram,
	next domain.OPNsensePolicyProgram,
) bool {
	if previous == nil || !slices.Contains(previous.Model.Sources, source) {
		return false
	}
	same := func(rule domain.OPNsensePolicyRule) bool {
		return rule.SubjectID == source.SubjectID && rule.Device == source.Device && rule.InterfaceKey == source.InterfaceKey &&
			rule.Source == source.Source
	}
	oldRules, newRules := slices.Clone(previous.Rules), slices.Clone(next.Rules)
	oldRules = slices.DeleteFunc(oldRules, func(rule domain.OPNsensePolicyRule) bool { return !same(rule) })
	newRules = slices.DeleteFunc(newRules, func(rule domain.OPNsensePolicyRule) bool { return !same(rule) })
	return reflect.DeepEqual(oldRules, newRules)
}
