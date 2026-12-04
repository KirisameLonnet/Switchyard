package compiler

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

func validOPNsensePolicyScope(tenant string, model domain.OPNsensePolicyModel) bool {
	return tenant == model.TenantID && validPlanID(model.NodeID) && validPlanID(model.NamespaceID) &&
		model.SystemVersion == domain.OPNsenseScopedRuleVersion && model.Lease.Sequence > 0 && model.Lease.Sequence <= 990000 &&
		(domain.OPNsenseRuleLease{UUID: model.Lease.AnchorUUID, Lease: model.Lease.ID}).Valid()
}

func OPNsensePolicyProgramDigest(program domain.OPNsensePolicyProgram) string {
	raw, _ := json.Marshal(program)
	return policyDigest(raw)
}

func compileOPNsensePolicyRemoval(tenant string, model domain.OPNsensePolicyModel) (domain.OPNsensePolicyProgram, error) {
	scope, err := model.Scope.Canonical()
	if err != nil || !validOPNsensePolicyScope(tenant, model) || !validPathDigest(model.RemovalOf) ||
		model.Sources == nil || len(model.Sources) != 0 || model.Egresses == nil || len(model.Egresses) != 0 {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	model.Scope = scope
	return domain.OPNsensePolicyProgram{SchemaVersion: domain.OPNsensePolicyVersion, Model: model, Rules: []domain.OPNsensePolicyRule{}}, nil
}

func OPNsensePolicyAnchorDigest(lease domain.OPNsensePolicyLease, rows []string) (string, bool) {
	if !NeutralOPNsenseDevicePolicyAnchor(lease, rows) {
		return "", false
	}
	return opnsensePolicyGroupDigest(rows), true
}

func opnsensePolicyGroupDigest(rows []string) string {
	var group bytes.Buffer
	encoder := json.NewEncoder(&group)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(rows)
	return policyDigest(bytes.TrimSuffix(group.Bytes(), []byte("\n")))
}

func validOPNsensePolicyRemovalPreparation(p domain.OPNsensePolicyPreparation) bool {
	removal := p.Removal
	if removal == nil || p.NativeCandidateDigest != policyDigest(nil) || p.GroupBeforeDigest == p.CandidateGroupDigest ||
		p.ProtectionGroupDigest == p.CandidateGroupDigest || p.GroupBeforeDigest != opnsensePolicyGroupDigest(p.OriginalRows) {
		return false
	}
	anchor, ok := OPNsensePolicyAnchorDigest(p.Program.Model.Lease, []string{removal.AnchorRow})
	if !ok || anchor != p.CandidateGroupDigest || !exactOPNsenseAnchorInGroup(p.OriginalRows, removal.AnchorRow) {
		return false
	}
	program, err := compileOPNsensePolicyRemoval(p.Program.Model.TenantID, p.Program.Model)
	return err == nil && reflect.DeepEqual(p.Program, program) && OPNsensePolicyRemovalMatches(program, removal.Predecessor)
}

func exactOPNsenseAnchorInGroup(rows []string, anchor string) bool {
	found := 0
	for _, row := range rows {
		if row == anchor {
			found++
		}
	}
	return found == 1
}

func OPNsensePolicyRemovalMatches(target, predecessor domain.OPNsensePolicyProgram) bool {
	old := predecessor.Model
	if predecessor.SchemaVersion != domain.OPNsensePolicyVersion || !validOPNsensePolicyScope(old.TenantID, old) ||
		old.RemovalOf != "" || len(old.Sources) == 0 || len(predecessor.Rules) == 0 || len(predecessor.Rules) > MaxOPNsensePolicyRules ||
		len(RenderOPNsensePolicy(predecessor)) == 0 || target.Model.RemovalOf != OPNsensePolicyProgramDigest(predecessor) {
		return false
	}
	old.Sources, old.Egresses = []domain.OPNsensePolicySource{}, []domain.OPNsensePolicyEgress{}
	old.RemovalOf = target.Model.RemovalOf
	return reflect.DeepEqual(old, target.Model)
}

func OPNsensePolicyProtectionProgram(p domain.OPNsensePolicyPreparation) (domain.OPNsensePolicyProgram, error) {
	if p.ContinuationProtection != nil {
		protection, _, err := PFContinuationProtectionPrograms(p)
		return protection, err
	}
	program := p.Program
	if program.Model.RemovalOf != "" {
		if p.Removal == nil || !OPNsensePolicyRemovalMatches(program, p.Removal.Predecessor) {
			return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
		}
		program = p.Removal.Predecessor
	}
	return scopedOPNsenseMeshProtection(program, p.MeshLocal)
}

func OPNsensePolicyTransitionProtection(p domain.OPNsensePolicyPreparation) (domain.OPNsensePolicyProgram, error) {
	if p.WithdrawFrom != nil {
		return scopedOPNsenseMeshProtection(*p.WithdrawFrom, p.MeshLocal)
	}
	return OPNsensePolicyProtectionProgram(p)
}

func scopedOPNsenseMeshProtection(program domain.OPNsensePolicyProgram, baseline *domain.OPNsenseMeshLocalBaseline) (domain.OPNsensePolicyProgram, error) {
	if baseline == nil || len(baseline.Program.Model.Sources) == 0 {
		return OPNsensePolicyBlockingProgram(program)
	}
	affected := OPNsenseMeshAffectedProgram(program, baseline)
	if len(affected.Model.Sources) == 0 {
		return baseline.Program, nil
	}
	protection, err := OPNsensePolicyBlockingProgram(affected)
	if err != nil {
		return domain.OPNsensePolicyProgram{}, err
	}
	protection.Model = program.Model
	protection.Rules = append(slices.Clone(baseline.Program.Rules), protection.Rules...)
	return protection, nil
}

// OPNsenseMeshAffectedProgram selects the sources whose states may be
// drained during mesh protection in a shared native group.
func OPNsenseMeshAffectedProgram(program domain.OPNsensePolicyProgram, baseline *domain.OPNsenseMeshLocalBaseline) domain.OPNsensePolicyProgram {
	if baseline == nil {
		return program
	}
	local := baseline.Program
	program.Model.Sources = slices.DeleteFunc(slices.Clone(program.Model.Sources), func(source domain.OPNsensePolicySource) bool {
		return slices.Contains(local.Model.Sources, source)
	})
	program.Rules = slices.DeleteFunc(slices.Clone(program.Rules), func(rule domain.OPNsensePolicyRule) bool {
		return isOPNsenseLocalRule(local, rule)
	})
	return program
}
