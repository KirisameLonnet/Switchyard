package main

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

func addSchemaFragment(node *yaml.Node, content string) error {
	if node == nil || node.Kind != yaml.MappingNode {
		return fmt.Errorf("missing role binding schema")
	}
	var fragment yaml.Node
	if err := yaml.Unmarshal([]byte(content), &fragment); err != nil {
		return err
	}
	for i := 0; i < len(fragment.Content[0].Content); i += 2 {
		if field(node, fragment.Content[0].Content[i].Value) != nil {
			return fmt.Errorf("duplicate binding schema constraint %s", fragment.Content[0].Content[i].Value)
		}
	}
	node.Content = append(node.Content, fragment.Content[0].Content...)
	return nil
}

func augmentRoleBinding(root *yaml.Node) error {
	if err := requiredQueryParameters(root, "/v1/role-binding", []string{"tenantId", "nodeId", "ingressPointId", "subjectId"}); err != nil {
		return err
	}
	params := field(field(field(field(root, "paths"), "/v1/role-binding"), "get"), "parameters")
	for _, param := range params.Content {
		if err := addSchemaFragment(field(param, "schema"), "maxLength: 256\n"); err != nil {
			return err
		}
	}
	schemas := field(field(root, "components"), "schemas")
	for _, name := range []string{"PreviewRoleBindingRequest", "SubmitRoleBindingRequest"} {
		schema := field(schemas, "switchyard.v1."+name)
		properties := field(schema, "properties")
		if err := augmentPrecondition(schema, properties); err != nil {
			return err
		}
		for _, id := range []string{"tenantId", "nodeId", "ingressPointId", "subjectId"} {
			if err := addSchemaFragment(field(properties, id), "minLength: 1\nmaxLength: 256\n"); err != nil {
				return err
			}
		}
		if name == "SubmitRoleBindingRequest" {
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
	for _, name := range []string{"RoleBindingConfig", "RoleBindingPolicy", "RoleBindingInterface", "RoleBindingManagement"} {
		if err := addSchemaFragment(field(schemas, "switchyard.v1."+name), "additionalProperties: false\n"); err != nil {
			return err
		}
	}
	config := field(schemas, "switchyard.v1.RoleBindingConfig")
	if err := addSchemaFragment(field(field(config, "properties"), "schemaVersion"), "enum: [switchyard.role-binding.v1]\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(config, "oneOf:\n  - required: [policy, management]\n    properties:\n      managed:\n        enum: [true]\n  - properties:\n      managed:\n        enum: [false]\n    not:\n      anyOf:\n        - required: [policy]\n        - required: [management]\n"); err != nil {
		return err
	}
	policy := field(field(schemas, "switchyard.v1.RoleBindingPolicy"), "properties")
	if err := addSchemaFragment(field(policy, "resourceId"), "minLength: 1\nmaxLength: 256\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(policy, "revision"), "pattern: '^[1-9][0-9]*$'\n"); err != nil {
		return err
	}
	if err := addSchemaFragment(field(policy, "digest"), "pattern: '^[0-9a-f]{64}$'\n"); err != nil {
		return err
	}
	iface := field(field(schemas, "switchyard.v1.RoleBindingInterface"), "properties")
	for _, id := range []string{"namespaceId", "sourceKey", "interfaceId"} {
		if err := addSchemaFragment(field(iface, id), "minLength: 1\nmaxLength: 256\n"); err != nil {
			return err
		}
	}
	management := field(field(schemas, "switchyard.v1.RoleBindingManagement"), "properties")
	if err := addSchemaFragment(field(management, "confirmationRevision"), "pattern: '^[1-9][0-9]*$'\n"); err != nil {
		return err
	}
	for _, name := range []string{"internetDestinations", "internalDestinations", "managementDestinations"} {
		if err := addSchemaFragment(field(management, name), "maxItems: 256\n"); err != nil {
			return err
		}
	}
	return addSchemaFragment(field(management, "internetDestinations"), "minItems: 1\n")
}
