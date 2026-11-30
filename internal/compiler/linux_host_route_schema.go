package compiler

func hostPathSelectionSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	fields := map[string]intentJSONField{"stateId": required(text), "kind": required(text)}
	for _, name := range []string{"nextStateId", "routeId", "nextHopId", "outgoingInterfaceId", "linkId"} {
		fields[name] = optional(text)
	}
	return intentObjectSchema(fields)
}

func hostPathWitnessSchema() *intentJSONSchema {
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
	selection := hostPathSelectionSchema()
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
	return intentObjectSchema(map[string]intentJSONField{
		"trace": required(intentObjectSchema(trace)), "packetContexts": required(arrayOf(intentObjectSchema(packet))),
		"forwardHops": required(hop), "returnHops": required(hop), "ingressSourceRange": required(text),
		"natLeases": optional(arrayOf(intentObjectSchema(strings("id", "tenantId", "nodeId")))),
	})
}

func hostInventorySchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	strings := func(names ...string) map[string]intentJSONField {
		fields := make(map[string]intentJSONField, len(names))
		for _, name := range names {
			fields[name] = required(text)
		}
		return fields
	}
	witnessFields := strings("subjectId", "egressId", "namespaceId")
	witnessFields["path"] = required(hostPathWitnessSchema())
	addressClass := intentObjectSchema(strings("first", "last"))
	witnessFields["sources"] = optional(addressClass)
	witnessFields["destinations"] = optional(addressClass)
	portClass := intentObjectSchema(map[string]intentJSONField{"first": required(number), "last": required(number)})
	packetClass := intentObjectSchema(map[string]intentJSONField{
		"source": required(addressClass), "destination": required(addressClass),
		"protocols": required(arrayOf(number)), "destinationPorts": optional(portClass),
	})
	translation := intentObjectSchema(map[string]intentJSONField{
		"leaseId": required(text), "source": optional(text), "destination": optional(text),
	})
	selection := hostPathSelectionSchema()
	regions := arrayOf(intentObjectSchema(map[string]intentJSONField{
		"packets": required(packetClass), "selection": required(selection), "translation": optional(translation),
	}))
	witnessFields["regions"] = optional(intentObjectSchema(map[string]intentJSONField{
		"forward": required(regions), "return": required(regions),
	}))
	inventory := blockInventorySchema()
	inventory.fields["witnesses"] = required(arrayOf(intentObjectSchema(witnessFields)))
	return inventory
}

func hostCapabilitiesSchema(staged bool) *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	chain := intentObjectSchema(map[string]intentJSONField{
		"table": required(text), "chain": required(text), "leaseId": required(text), "baseDigest": required(text),
	})
	peer := intentObjectSchema(map[string]intentJSONField{
		"interface": required(text), "localPublicKeySha256": required(text), "peerPublicKeySha256": required(text),
		"endpoint": required(text), "mtu": required(number), "allowedIps": required(arrayOf(text)),
	})
	tunnel := intentObjectSchema(map[string]intentJSONField{
		"local": required(peer), "remote": required(peer), "routeProtocol": required(text),
	})
	egress := intentObjectSchema(map[string]intentJSONField{
		"id": required(text), "leaseId": required(text), "interface": required(text), "routingContextId": required(text),
		"gateway": optional(text), "family": optional(text), "wireGuard": optional(tunnel),
		"mark": required(number), "mask": required(number), "table": required(number),
		"lookupPriority": required(number), "terminalPriority": required(number),
		"state": optional(text),
	})
	node := intentObjectSchema(map[string]intentJSONField{
		"nodeId": required(text), "namespaceId": required(text), "ownerTenant": required(text), "nftVersion": required(text),
		"prerouting": required(chain), "forwarding": required(chain), "egresses": required(arrayOf(egress)),
		"wireGuardIntervals": optional(&intentJSONSchema{kind: intentBool}),
	})
	if staged {
		direct := intentObjectSchema(map[string]intentJSONField{"interface": required(text), "prefix": required(text)})
		routed := intentObjectSchema(map[string]intentJSONField{
			"interface": required(text), "prefix": required(text), "gateway": required(text), "gatewayPrefix": required(text),
		})
		node.fields["return"] = optional(intentObjectSchema(map[string]intentJSONField{
			"table": required(number), "directRoutes": required(arrayOf(direct)), "transitRoutingContextId": optional(text),
			"routedRoutes": optional(arrayOf(routed)), "routingContextId": optional(text), "attachments": optional(arrayOf(hostPathWitnessSchema())),
		}))
	}
	return intentObjectSchema(map[string]intentJSONField{"schemaVersion": required(text), "nodes": required(arrayOf(node))})
}
