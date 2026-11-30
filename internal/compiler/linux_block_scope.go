package compiler

import (
	"net/netip"
	"reflect"

	"switchyard/internal/domain"
)

const LinuxScopedBlockReleaseCompiler = "switchyard.linux-block-scoped.release.v1"
const ScopedBlockInventorySchema = "switchyard.compile-scoped-inventory.v1"
const ScopedBlockCapabilitiesSchema = "switchyard.compile-scoped-capabilities.v1"
const MaxLinuxBlockRules = 256

type LinuxBlockRule struct {
	Source      domain.LinuxForwardBlock
	Destination netip.Prefix // Invalid only for legacy source-only programs.
	Return      bool
}

// LinuxBlockRules is shared by JSON rendering, native Netlink encoding and
// exact readback. Expansion is bounded before allocating a native batch.
func LinuxBlockRules(program domain.LinuxBlockProgram) ([]LinuxBlockRule, error) {
	if program.Removal != nil {
		if !program.Removal.Valid() || program.Removal.ResourceID != program.LeaseID || program.Drop == nil || len(program.Drop) != 0 || program.Scope != nil {
			return nil, ErrCompile
		}
		return []LinuxBlockRule{}, nil
	}
	if len(program.Drop) == 0 || len(program.Drop) > 4096 {
		return nil, ErrCompile
	}
	if program.Scope == nil {
		result := make([]LinuxBlockRule, 0, len(program.Drop))
		for _, source := range program.Drop {
			result = append(result, LinuxBlockRule{Source: source})
		}
		return result, nil
	}
	scope, err := program.Scope.Canonical()
	if err != nil || !reflect.DeepEqual(scope, *program.Scope) {
		return nil, ErrCompile
	}
	result := []LinuxBlockRule{}
	for _, source := range program.Drop {
		if !validPlanID(source.SubjectID) || !validLinuxInterface(source.Interface) || !source.Source.IsValid() || source.Source != source.Source.Masked() || !validAddress(source.Source.Addr()) {
			return nil, ErrCompile
		}
		for index, prefixes := range [][]netip.Prefix{scope.InternalDestinations, scope.ManagementDestinations, scope.InternetDestinations} {
			for _, prefix := range prefixes {
				if source.Source.Addr().BitLen() != prefix.Addr().BitLen() {
					continue
				}
				if len(result) >= MaxLinuxBlockRules {
					return nil, ErrCompile
				}
				result = append(result, LinuxBlockRule{Source: source, Destination: prefix, Return: index < 2})
			}
		}
	}
	if len(result) == 0 {
		return nil, ErrCompile
	}
	return result, nil
}

func scopedBlockInventorySchema() *intentJSONSchema {
	schema := blockInventorySchema()
	text := &intentJSONSchema{kind: intentString}
	schema.fields["scope"] = required(intentObjectSchema(map[string]intentJSONField{"schemaVersion": required(text), "internetDestinations": required(arrayOf(text)), "internalDestinations": required(arrayOf(text)), "managementDestinations": required(arrayOf(text))}))
	return schema
}
