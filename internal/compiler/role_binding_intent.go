package compiler

import (
	"encoding/json"

	"switchyard/internal/domain"
)

// ParseRoleBindingIntent validates an uncommitted desired binding. This is
// deliberately separate from policy compilation: a binding difference alone
// cannot satisfy the native preview/commit PlanHash contract.
func ParseRoleBindingIntent(expectedTenant string, raw []byte) (domain.RoleBindingIntent, error) {
	var empty domain.RoleBindingIntent
	if len(raw) == 0 || len(raw) > MaxIntentSnapshotBytes || !validJSONStringUnicode(raw) || validateSnapshotJSON(raw, roleBindingSchema()) != nil {
		return empty, domain.ErrRoleBinding
	}
	var intent domain.RoleBindingIntent
	if json.Unmarshal(raw, &intent) != nil || intent.Subject.TenantID != expectedTenant {
		return empty, domain.ErrRoleBinding
	}
	return intent.Canonical()
}

func roleBindingSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	boolean := &intentJSONSchema{kind: intentBool}
	fields := func(names ...string) map[string]intentJSONField {
		result := map[string]intentJSONField{}
		for _, name := range names {
			result[name] = required(text)
		}
		return result
	}
	subject := intentObjectSchema(fields("tenantId", "nodeId", "ingressPointId", "subjectId"))
	policyFields := fields("tenantId", "resourceId", "digest")
	policyFields["revision"] = required(number)
	ref := intentObjectSchema(map[string]intentJSONField{"scope": required(intentObjectSchema(fields("tenantId", "nodeId", "namespaceId", "ingressPointId"))), "source": required(intentObjectSchema(fields("kind", "nativeKey"))), "interfaceId": required(text)})
	management := intentObjectSchema(map[string]intentJSONField{"interface": required(ref), "confirmationRevision": required(number), "visibility": required(text), "internetDestinations": required(arrayOf(text)), "internalDestinations": required(arrayOf(text)), "managementDestinations": required(arrayOf(text))})
	return intentObjectSchema(map[string]intentJSONField{"schemaVersion": required(text), "subject": required(subject), "managed": required(boolean), "policy": optional(intentObjectSchema(policyFields)), "management": optional(management)})
}
