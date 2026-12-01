package main

import "gopkg.in/yaml.v3"

func augmentEgressTarget(root *yaml.Node) error {
	if err := requiredQueryParameters(root, "/v1/egress-target", []string{"tenantId", "egressId"}); err != nil {
		return err
	}
	params := field(field(field(field(root, "paths"), "/v1/egress-target"), "get"), "parameters")
	for _, param := range params.Content {
		if err := addSchemaFragment(field(param, "schema"), "maxLength: 256\n"); err != nil {
			return err
		}
	}
	schemas := field(field(root, "components"), "schemas")
	for _, name := range []string{"PreviewEgressTargetRequest", "SubmitEgressTargetRequest"} {
		schema := field(schemas, "switchyard.v1."+name)
		properties := field(schema, "properties")
		if err := augmentPrecondition(schema, properties); err != nil {
			return err
		}
		for _, name := range []string{"tenantId", "egressId"} {
			if err := addSchemaFragment(field(properties, name), "minLength: 1\nmaxLength: 256\n"); err != nil {
				return err
			}
		}
		if name == "SubmitEgressTargetRequest" {
			for _, id := range []string{"requestId", "idempotencyKey"} {
				if err := addSchemaFragment(field(properties, id), "minLength: 1\nmaxLength: 1024\n"); err != nil {
					return err
				}
			}
			if err := addSchemaFragment(field(properties, "planHash"), "pattern: '^[0-9a-f]{64}$'\n"); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{"EgressTargetConfig", "EgressTargetInput", "EgressTargetInterface", "EgressTargetCandidate"} {
		if err := addSchemaFragment(field(schemas, "switchyard.v1."+name), "additionalProperties: false\n"); err != nil {
			return err
		}
	}
	config := field(field(schemas, "switchyard.v1.EgressTargetConfig"), "properties")
	if err := addSchemaFragment(field(config, "schemaVersion"), "enum: [switchyard.egress-target.v1]\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(config, "alias"), "maxLength: 256\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(config, "confirmationRevision"), "pattern: '^[1-9][0-9]*$'\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(config, "targets"), "minItems: 1\nmaxItems: 2\n"); err != nil {
		return err
	}
	input := field(field(schemas, "switchyard.v1.EgressTargetInput"), "properties")
	if err := addSchemaFragment(field(input, "resourceId"), "minLength: 1\nmaxLength: 256\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(input, "generation"), "pattern: '^[1-9][0-9]*$'\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(input, "digest"), "pattern: '^[0-9a-f]{64}$'\n"); err != nil {
		return err
	}
	iface := field(field(schemas, "switchyard.v1.EgressTargetInterface"), "properties")
	for _, name := range []string{"nodeId", "namespaceId", "ingressPointId", "sourceKey", "interfaceId"} {
		if err := addSchemaFragment(field(iface, name), "minLength: 1\nmaxLength: 256\n"); err != nil {
			return err
		}
	}
	candidate := field(field(schemas, "switchyard.v1.EgressTargetCandidate"), "properties")
	for _, name := range []string{"candidateId", "leaseId"} {
		if err := addSchemaFragment(field(candidate, name), "minLength: 1\nmaxLength: 256\n"); err != nil {
			return err
		}
	}
	if err := addSchemaFragment(field(candidate, "subjectId"), "maxLength: 256\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(candidate, "family"), "enum: [ipv4, ipv6]\n"); err != nil {
		return err
	}
	projection := field(field(schemas, "switchyard.v1.EgressTargetProjection"), "properties")
	if err := addSchemaFragment(field(projection, "frozenLink"), "enum: [up, down, unknown]\n"); err != nil {
		return err
	}
	endpoint := field(field(schemas, "switchyard.v1.EgressTargetFrozenEndpoint"), "properties")
	if err := addSchemaFragment(field(endpoint, "platform"), "enum: [linux, opnsense]\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(endpoint, "frozenAvailability"), "enum: [available, unavailable, unknown]\n"); err != nil {
		return err
	}
	return addSchemaFragment(field(field(field(schemas, "switchyard.v1.PreviewEgressTargetResponse"), "properties"), "effect"), "enum: [configuration-only-no-native-change]\n")
}
