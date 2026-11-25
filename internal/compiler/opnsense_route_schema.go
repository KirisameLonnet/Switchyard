package compiler

func opnsenseInventorySchema() *intentJSONSchema {
	inventory := hostInventorySchema()
	witness := inventory.fields["witnesses"].schema.item
	witness.fields["nodeId"] = required(&intentJSONSchema{kind: intentString})
	delete(witness.fields, "sources")
	delete(witness.fields, "destinations")
	return inventory
}

func opnsenseCapabilitiesSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	strings := func(names ...string) map[string]intentJSONField {
		fields := make(map[string]intentJSONField, len(names))
		for _, name := range names {
			fields[name] = required(text)
		}
		return fields
	}
	gateway := intentObjectSchema(strings("name", "interfaceKey", "device", "nextHop"))
	rule := strings("uuid", "lease", "modelDigest", "family", "interfaceKey", "device", "protocol", "source", "destination")
	rule["sequence"], rule["destinationPort"] = required(number), required(number)
	rule["currentGateway"], rule["targetGateway"] = required(gateway), required(gateway)
	evidence := strings("schemaVersion", "systemVersion", "pfRuleSha256", "pfRulesSha256")
	evidence["rule"], evidence["pfRulePosition"] = required(intentObjectSchema(rule)), required(number)
	candidate := intentObjectSchema(map[string]intentJSONField{
		"egressId": required(text), "evidence": required(intentObjectSchema(evidence)),
	})
	binding := intentObjectSchema(map[string]intentJSONField{
		"subjectId": required(text), "candidates": required(arrayOf(candidate)),
	})
	node := strings("nodeId", "namespaceId", "ownerTenant")
	node["rules"] = required(arrayOf(binding))
	return intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(text), "nodes": required(arrayOf(intentObjectSchema(node))),
	})
}
