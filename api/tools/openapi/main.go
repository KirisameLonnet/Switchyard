// Command openapi makes the required, nonempty query fields explicit in
// generated OpenAPI. The upstream generator does not propagate
// google.api.field_behavior REQUIRED onto query parameters. It fails if the
// expected required-field contract changes. The ID minLength=1 constraint is
// a local rule, not derived from the descriptor; maintain it together with the
// nonempty requirement in the proto comments and validate it in the handler.
package main

import (
	"bytes"
	"fmt"
	"os"
	"slices"

	annotations "google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
	"gopkg.in/yaml.v3"
)

func main() {
	if len(os.Args) != 3 {
		fail(fmt.Errorf("usage: openapi <generated-yaml> <descriptor-set>"))
	}
	if err := validateDescriptor(os.Args[2]); err != nil {
		fail(err)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fail(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		fail(err)
	}
	if len(doc.Content) != 1 {
		fail(fmt.Errorf("invalid generated OpenAPI document"))
	}
	if err := requiredQueryParameters(doc.Content[0], "/v1/ingress-subject", []string{"tenantId", "subjectId"}); err != nil {
		fail(err)
	}
	for _, path := range []string{"/v1/commit-work", "/v1/commit-work/artifact"} {
		if err := requiredQueryParameters(doc.Content[0], path, []string{"tenantId", "resourceId", "workId"}); err != nil {
			fail(err)
		}
		if err := augmentWorkQuery(doc.Content[0], path); err != nil {
			fail(err)
		}
	}
	if err := requiredQueryParameters(doc.Content[0], "/v1/commit-works", []string{"tenantId", "resourceId"}, "beforeRevision", "pageSize"); err != nil {
		fail(err)
	}
	if err := requiredQueryParameters(doc.Content[0], "/v1/current-intent", []string{"tenantId", "resourceId"}, "revision"); err != nil {
		fail(err)
	}
	if err := augmentCurrentIntentQuery(doc.Content[0]); err != nil {
		fail(err)
	}
	if err := augmentRelease(field(field(field(doc.Content[0], "components"), "schemas"), "switchyard.v1.SubmitIntentRequest")); err != nil {
		fail(err)
	}
	if err := augmentPreview(field(field(field(doc.Content[0], "components"), "schemas"), "switchyard.v1.PreviewIntentRequest")); err != nil {
		fail(err)
	}
	if err := augmentRoleBinding(doc.Content[0]); err != nil {
		fail(err)
	}
	if err := augmentObjectLibrary(doc.Content[0]); err != nil {
		fail(err)
	}
	if err := augmentEgressTarget(doc.Content[0]); err != nil {
		fail(err)
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(4)
	if err := encoder.Encode(&doc); err != nil {
		fail(err)
	}
	if err := encoder.Close(); err != nil {
		fail(err)
	}
	if err := os.WriteFile(os.Args[1], output.Bytes(), 0o600); err != nil {
		fail(err)
	}
}

func augmentPreview(schema *yaml.Node) error {
	if schema == nil || field(schema, "additionalProperties") != nil {
		return fmt.Errorf("unexpected preview request schema")
	}
	properties, required := field(schema, "properties"), field(schema, "required")
	if required == nil || required.Kind != yaml.SequenceNode {
		return fmt.Errorf("missing preview required fields")
	}
	seen := map[string]bool{}
	for _, item := range required.Content {
		if seen[item.Value] {
			return fmt.Errorf("duplicate preview required field")
		}
		seen[item.Value] = true
	}
	for _, name := range []string{"tenantId", "resourceId", "candidate"} {
		item := field(properties, name)
		if item == nil || !seen[name] || field(item, "type") == nil || field(item, "type").Value != "string" {
			return fmt.Errorf("unexpected preview field %s", name)
		}
		delete(seen, name)
		if field(item, "minLength") != nil || field(item, "maxLength") != nil {
			return fmt.Errorf("unexpected preview constraint")
		}
		maximum := "1024" // IDs are additionally limited to 1024 UTF-8 bytes.
		if name == "candidate" {
			maximum = "699052" // base64 of 512 KiB
		}
		item.Content = append(item.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "minLength"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "1"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "maxLength"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: maximum})
	}
	if len(seen) != 0 {
		return fmt.Errorf("unexpected preview required field")
	}
	return augmentPrecondition(schema, properties)
}

// OpenAPI maxLength counts characters; the HTTP handler also enforces the
// stricter 1024-byte UTF-8 boundary.
func augmentCurrentIntentQuery(root *yaml.Node) error {
	params := field(field(field(field(root, "paths"), "/v1/current-intent"), "get"), "parameters")
	if params == nil || params.Kind != yaml.SequenceNode {
		return fmt.Errorf("current intent query parameters not found")
	}
	seen := map[string]bool{}
	for _, param := range params.Content {
		name, schema := field(param, "name"), field(param, "schema")
		if name == nil || seen[name.Value] || schema == nil || schema.Kind != yaml.MappingNode || field(schema, "type") == nil || field(schema, "type").Value != "string" {
			return fmt.Errorf("invalid current intent query parameter")
		}
		seen[name.Value] = true
		var key, tag, value string
		switch name.Value {
		case "tenantId", "resourceId":
			key, tag, value = "maxLength", "!!int", "1024"
		case "revision":
			if required := field(param, "required"); required != nil && required.Value != "false" {
				return fmt.Errorf("revision must be an optional query parameter")
			}
			key, tag, value = "pattern", "!!str", "^[1-9][0-9]{0,19}$"
		default:
			return fmt.Errorf("unexpected current intent query parameter")
		}
		if existing := field(schema, key); existing != nil {
			if existing.Tag != tag || existing.Value != value {
				return fmt.Errorf("incompatible current intent query constraint")
			}
		} else {
			schema.Content = append(schema.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value})
		}
	}
	if len(seen) != 3 {
		return fmt.Errorf("missing current intent query parameter")
	}
	return nil
}

// maxLength counts Unicode characters in OpenAPI, while the handler enforces
// a stricter limit of 1024 UTF-8 bytes. Both constraints apply to a request.
func augmentWorkQuery(root *yaml.Node, path string) error {
	params := field(field(field(field(root, "paths"), path), "get"), "parameters")
	if params == nil || params.Kind != yaml.SequenceNode {
		return fmt.Errorf("work query parameters not found")
	}
	seen := map[string]bool{}
	for _, param := range params.Content {
		name := field(param, "name")
		if name == nil || seen[name.Value] {
			return fmt.Errorf("duplicate or missing work query parameter")
		}
		seen[name.Value] = true
		schema := field(param, "schema")
		if schema == nil || schema.Kind != yaml.MappingNode || field(schema, "type") == nil || field(schema, "type").Value != "string" {
			return fmt.Errorf("invalid work query schema")
		}
		var key, value, tag string
		switch name.Value {
		case "tenantId", "resourceId":
			key, value, tag = "maxLength", "1024", "!!int"
		case "workId":
			key, value, tag = "pattern", "^work-[0-9a-f]{64}$", "!!str"
		default:
			return fmt.Errorf("unexpected work query parameter")
		}
		if existing := field(schema, key); existing != nil {
			if existing.Tag != tag || existing.Value != value {
				return fmt.Errorf("incompatible work query constraint")
			}
		} else {
			schema.Content = append(schema.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value})
		}
	}
	if len(seen) != 3 || !seen["tenantId"] || !seen["resourceId"] || !seen["workId"] {
		return fmt.Errorf("missing work query parameter")
	}
	return nil
}

func requiredQueryParameters(root *yaml.Node, path string, names []string, optional ...string) error {
	params := field(field(field(field(root, "paths"), path), "get"), "parameters")
	if params == nil || params.Kind != yaml.SequenceNode {
		return fmt.Errorf("query parameters not found for %s", path)
	}
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		allowed[name] = true
	}
	seen := make(map[string]bool)
	for _, param := range params.Content {
		name := field(param, "name")
		if name == nil || seen[name.Value] || !allowed[name.Value] && !slices.Contains(optional, name.Value) {
			return fmt.Errorf("unexpected or duplicate query parameter for %s", path)
		}
		seen[name.Value] = true
		if !allowed[name.Value] {
			continue
		}
		schema := field(param, "schema")
		fieldType := field(schema, "type")
		if fieldType == nil || fieldType.Value != "string" {
			return fmt.Errorf("query ID must be a string for %s", path)
		}
		minLength := field(schema, "minLength")
		if minLength == nil {
			schema.Content = append(schema.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "minLength"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "1"})
		} else if minLength.Tag != "!!int" || minLength.Value != "1" {
			return fmt.Errorf("query ID has incompatible minimum length for %s", path)
		}
		required := field(param, "required")
		if required == nil {
			param.Content = append(param.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "required"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
		} else if required.Tag != "!!bool" || required.Value != "true" {
			return fmt.Errorf("query parameter has incompatible required setting for %s", path)
		}
	}
	if len(seen) != len(names)+len(optional) {
		return fmt.Errorf("missing query parameters for %s", path)
	}
	return nil
}

// The generator does not express the precondition oneof. These constraints
// describe the HTTP JSON representation; the handler enforces them and also
// checks byte lengths and the uint64 upper bound, which OpenAPI cannot express
// on a decimal string without an unwieldy regular expression.
func augmentRelease(schema *yaml.Node) error {
	if schema == nil || field(schema, "oneOf") != nil || field(schema, "additionalProperties") != nil {
		return fmt.Errorf("unexpected release request schema")
	}
	properties := field(schema, "properties")
	required := field(schema, "required")
	if required == nil || required.Kind != yaml.SequenceNode {
		return fmt.Errorf("missing release required fields")
	}
	requiredFields := map[string]bool{}
	for _, item := range required.Content {
		if requiredFields[item.Value] {
			return fmt.Errorf("duplicate release required field")
		}
		requiredFields[item.Value] = true
	}
	for _, name := range []string{"tenantId", "resourceId", "requestId", "idempotencyKey", "intentJson"} {
		item := field(properties, name)
		if item == nil || !requiredFields[name] || field(item, "minLength") != nil || field(item, "type") == nil || field(item, "type").Value != "string" {
			return fmt.Errorf("unexpected release field %s", name)
		}
		delete(requiredFields, name)
		item.Content = append(item.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "minLength"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "1"})
	}
	if len(requiredFields) != 0 {
		return fmt.Errorf("unexpected required release field")
	}
	return augmentPrecondition(schema, properties)
}

func augmentPrecondition(schema, properties *yaml.Node) error {
	create, revision := field(properties, "createIfAbsent"), field(properties, "expectedRevision")
	if create == nil || revision == nil || field(create, "type") == nil || field(create, "type").Value != "boolean" || field(revision, "type") == nil || field(revision, "type").Value != "string" || field(create, "enum") != nil || field(revision, "pattern") != nil {
		return fmt.Errorf("unexpected intent precondition schema")
	}
	var fragment yaml.Node
	if err := yaml.Unmarshal([]byte("oneOf:\n  - required: [createIfAbsent]\n  - required: [expectedRevision]\nadditionalProperties: false\n"), &fragment); err != nil {
		return err
	}
	schema.Content = append(schema.Content, fragment.Content[0].Content...)
	create.Content = append(create.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enum"}, &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}}})
	revision.Content = append(revision.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "pattern"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "^[1-9][0-9]*$"})
	return nil
}

func validateDescriptor(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(data, &set); err != nil {
		return err
	}
	seen := map[string]bool{}
	workSeen := map[string]bool{}
	currentSeen := map[string]bool{}
	previewSeen := map[string]bool{}
	releaseSeen := false
	for _, file := range set.File {
		if file.GetName() == "switchyard/v1/preview.proto" {
			for _, message := range file.MessageType {
				if message.GetName() != "PreviewIntentRequest" {
					continue
				}
				kinds := map[string]descriptorpb.FieldDescriptorProto_Type{
					"tenant_id": descriptorpb.FieldDescriptorProto_TYPE_STRING, "resource_id": descriptorpb.FieldDescriptorProto_TYPE_STRING,
					"expected_revision": descriptorpb.FieldDescriptorProto_TYPE_UINT64, "candidate": descriptorpb.FieldDescriptorProto_TYPE_BYTES,
					"create_if_absent":          descriptorpb.FieldDescriptorProto_TYPE_BOOL,
					"expected_input_generation": descriptorpb.FieldDescriptorProto_TYPE_UINT64,
				}
				for _, f := range message.Field {
					name := f.GetName()
					kind, ok := kinds[name]
					if !ok || previewSeen[name] || f.GetType() != kind {
						return fmt.Errorf("unexpected preview request field")
					}
					behaviors, ok := proto.GetExtension(f.GetOptions(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
					required := name != "expected_revision" && name != "create_if_absent" && name != "expected_input_generation"
					if !ok || required && (len(behaviors) != 1 || behaviors[0] != annotations.FieldBehavior_REQUIRED) || !required && len(behaviors) != 0 {
						return fmt.Errorf("unexpected preview field behavior")
					}
					previewSeen[name] = true
				}
			}
		}
		if file.GetName() == "switchyard/v1/current_intent.proto" {
			for _, message := range file.MessageType {
				if message.GetName() != "GetCurrentIntentRequest" {
					continue
				}
				for _, f := range message.Field {
					name := f.GetName()
					expected := descriptorpb.FieldDescriptorProto_TYPE_STRING
					if name == "revision" {
						expected = descriptorpb.FieldDescriptorProto_TYPE_UINT64
					}
					required := name != "revision"
					if (name != "tenant_id" && name != "resource_id" && name != "revision") || currentSeen[name] ||
						f.GetType() != expected || f.GetProto3Optional() == required {
						return fmt.Errorf("unexpected current intent request field")
					}
					behaviors, ok := proto.GetExtension(f.GetOptions(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
					if !ok || required && (len(behaviors) != 1 || behaviors[0] != annotations.FieldBehavior_REQUIRED) || !required && len(behaviors) != 0 {
						return fmt.Errorf("unexpected current intent request field behavior")
					}
					currentSeen[name] = true
				}
			}
		}
		if file.GetName() == "switchyard/v1/work.proto" {
			for _, message := range file.MessageType {
				if message.GetName() != "GetCommitWorkRequest" {
					continue
				}
				for _, f := range message.Field {
					name := f.GetName()
					if (name != "tenant_id" && name != "resource_id" && name != "work_id") || workSeen[name] || f.GetType() != descriptorpb.FieldDescriptorProto_TYPE_STRING {
						return fmt.Errorf("unexpected work request field")
					}
					behaviors, ok := proto.GetExtension(f.GetOptions(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
					if !ok || len(behaviors) != 1 || behaviors[0] != annotations.FieldBehavior_REQUIRED {
						return fmt.Errorf("work request field must have REQUIRED behavior")
					}
					workSeen[name] = true
				}
			}
		}
		if file.GetName() == "switchyard/v1/release.proto" {
			for _, message := range file.MessageType {
				if message.GetName() != "SubmitIntentRequest" {
					continue
				}
				if len(message.OneofDecl) != 1 || message.OneofDecl[0].GetName() != "precondition" {
					return fmt.Errorf("unexpected release precondition")
				}
				fields := map[string]descriptorpb.FieldDescriptorProto_Type{"create_if_absent": descriptorpb.FieldDescriptorProto_TYPE_BOOL, "expected_revision": descriptorpb.FieldDescriptorProto_TYPE_UINT64}
				for _, f := range message.Field {
					if kind, ok := fields[f.GetName()]; ok {
						if f.Type == nil || f.GetType() != kind || f.OneofIndex == nil || f.GetOneofIndex() != 0 {
							return fmt.Errorf("unexpected release precondition field")
						}
						delete(fields, f.GetName())
					}
				}
				if len(fields) != 0 {
					return fmt.Errorf("missing release precondition")
				}
				releaseSeen = true
			}
		}
		if file.GetName() != "switchyard/v1/inventory.proto" {
			continue
		}
		for _, message := range file.MessageType {
			if message.GetName() != "GetIngressSubjectRequest" {
				continue
			}
			for _, f := range message.Field {
				if f.GetName() != "tenant_id" && f.GetName() != "subject_id" {
					return fmt.Errorf("unexpected request field %q", f.GetName())
				}
				behaviors, ok := proto.GetExtension(f.GetOptions(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
				if !ok || len(behaviors) != 1 || behaviors[0] != annotations.FieldBehavior_REQUIRED {
					return fmt.Errorf("request field %q must have REQUIRED behavior", f.GetName())
				}
				seen[f.GetName()] = true
			}
		}
	}
	if len(seen) != 2 || len(workSeen) != 3 || len(currentSeen) != 3 || len(previewSeen) != 6 || !releaseSeen {
		return fmt.Errorf("missing required request fields")
	}
	return nil
}

func field(node *yaml.Node, name string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == name {
			return node.Content[i+1]
		}
	}
	return nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
