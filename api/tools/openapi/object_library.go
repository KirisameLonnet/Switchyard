package main

import "gopkg.in/yaml.v3"

func augmentObjectLibrary(root *yaml.Node) error {
	if err := requiredQueryParameters(root, "/v1/object-library", []string{"tenantId", "libraryId"}); err != nil {
		return err
	}
	params := field(field(field(field(root, "paths"), "/v1/object-library"), "get"), "parameters")
	for _, param := range params.Content {
		if err := addSchemaFragment(field(param, "schema"), "maxLength: 256\n"); err != nil {
			return err
		}
	}
	schemas := field(field(root, "components"), "schemas")
	for _, name := range []string{"PreviewObjectLibraryRequest", "SubmitObjectLibraryRequest"} {
		schema := field(schemas, "switchyard.v1."+name)
		properties := field(schema, "properties")
		if err := augmentPrecondition(schema, properties); err != nil {
			return err
		}
		for _, id := range []string{"tenantId", "libraryId"} {
			if err := addSchemaFragment(field(properties, id), "minLength: 1\nmaxLength: 256\n"); err != nil {
				return err
			}
		}
		if name == "SubmitObjectLibraryRequest" {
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
	for _, name := range []string{"ObjectLibraryConfig", "ObjectLibraryAddressGroup", "ObjectLibraryAddressMember", "ObjectLibraryRuleSource"} {
		if err := addSchemaFragment(field(schemas, "switchyard.v1."+name), "additionalProperties: false\n"); err != nil {
			return err
		}
	}
	config := field(field(schemas, "switchyard.v1.ObjectLibraryConfig"), "properties")
	if err := addSchemaFragment(field(config, "schemaVersion"), "enum: [switchyard.object-library.v1]\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(config, "addressGroups"), "maxItems: 256\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(config, "ruleSources"), "maxItems: 64\n"); err != nil {
		return err
	}
	group := field(field(schemas, "switchyard.v1.ObjectLibraryAddressGroup"), "properties")
	if err := addSchemaFragment(field(group, "id"), "minLength: 1\nmaxLength: 256\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(group, "members"), "minItems: 1\nmaxItems: 4096\n"); err != nil {
		return err
	}
	member := field(schemas, "switchyard.v1.ObjectLibraryAddressMember")
	if err := addSchemaFragment(member, "oneOf:\n  - required: [prefix]\n  - required: [groupId]\n"); err != nil {
		return err
	}
	for _, name := range []string{"id", "groupId"} {
		if err := addSchemaFragment(field(field(member, "properties"), name), "minLength: 1\nmaxLength: 256\n"); err != nil {
			return err
		}
	}
	if err := addSchemaFragment(field(field(member, "properties"), "prefix"), "minLength: 3\nmaxLength: 64\n"); err != nil {
		return err
	}
	source := field(field(schemas, "switchyard.v1.ObjectLibraryRuleSource"), "properties")
	for _, name := range []string{"sourceId", "groupId", "upstreamVersion"} {
		if err := addSchemaFragment(field(source, name), "minLength: 1\nmaxLength: 256\n"); err != nil {
			return err
		}
	}
	return addSchemaFragment(field(source, "upstreamSha256"), "pattern: '^[0-9a-f]{64}$'\n")
}
