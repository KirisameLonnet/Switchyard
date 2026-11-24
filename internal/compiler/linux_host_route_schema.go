package compiler

func hostInventorySchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	boolean := &intentJSONSchema{kind: intentBool}
	strings := func(names ...string) map[string]intentJSONField {
		fields := make(map[string]intentJSONField, len(names))
		for _, name := range names {
			fields[name] = required(text)
		}
		return fields
	}
	state := intentObjectSchema(strings("id", "tenantId", "family", "nodeId", "ingressInterfaceId", "routingContextId", "packetContextId"))
	selectionFields := strings("stateId", "kind")
	for _, field := range []string{"nextStateId", "routeId", "nextHopId", "outgoingInterfaceId", "linkId"} {
		selectionFields[field] = optional(text)
	}
	selection := intentObjectSchema(selectionFields)
	directionFields := strings("startStateId", "goalStateId")
	directionFields["snapshot"] = required(intentObjectSchema(strings("sourceId", "version", "digest")))
	directionFields["complete"] = required(boolean)
	directionFields["states"] = required(arrayOf(state))
	directionFields["selections"] = required(arrayOf(selection))
	direction := intentObjectSchema(directionFields)
	trace := strings("tenantId", "family")
	trace["forward"] = required(direction)
	trace["return"] = required(direction)
	packet := strings("id", "source", "destination")
	packet["length"] = required(number)
	hopFields := strings("receivingInterfaceId", "link", "selectedPrefix")
	hopFields["selection"] = required(selection)
	hopFields["outgoingMtu"] = required(number)
	hopFields["incomingMtu"] = required(number)
	for _, field := range []string{"gateway", "connectedPrefix", "natLeaseId"} {
		hopFields[field] = optional(text)
	}
	hopFields["peerOutboundAllowed"] = optional(arrayOf(text))
	hopFields["peerInboundAllowed"] = optional(arrayOf(text))
	hop := arrayOf(intentObjectSchema(hopFields))
	witnessFields := strings("subjectId", "egressId", "namespaceId")
	witnessFields["path"] = required(intentObjectSchema(map[string]intentJSONField{
		"trace": required(intentObjectSchema(trace)), "packetContexts": required(arrayOf(intentObjectSchema(packet))),
		"forwardHops": required(hop), "returnHops": required(hop), "ingressSourceRange": required(text),
		"natLeases": optional(arrayOf(intentObjectSchema(strings("id", "tenantId", "nodeId")))),
	}))
	inventory := blockInventorySchema()
	inventory.fields["witnesses"] = required(arrayOf(intentObjectSchema(witnessFields)))
	return inventory
}

func hostCapabilitiesSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	chain := intentObjectSchema(map[string]intentJSONField{
		"table": required(text), "chain": required(text), "leaseId": required(text), "baseDigest": required(text),
	})
	egress := intentObjectSchema(map[string]intentJSONField{
		"id": required(text), "leaseId": required(text), "interface": required(text), "routingContextId": required(text),
		"gateway": required(text), "mark": required(number), "mask": required(number), "table": required(number),
		"lookupPriority": required(number), "terminalPriority": required(number),
	})
	node := intentObjectSchema(map[string]intentJSONField{
		"nodeId": required(text), "namespaceId": required(text), "ownerTenant": required(text), "nftVersion": required(text),
		"prerouting": required(chain), "forwarding": required(chain), "egresses": required(arrayOf(egress)),
	})
	return intentObjectSchema(map[string]intentJSONField{"schemaVersion": required(text), "nodes": required(arrayOf(node))})
}
