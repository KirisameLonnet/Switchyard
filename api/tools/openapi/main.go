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
	params := field(field(field(field(doc.Content[0], "paths"), "/v1/ingress-subject"), "get"), "parameters")
	if params == nil || params.Kind != yaml.SequenceNode {
		fail(fmt.Errorf("inventory query parameters not found"))
	}
	seen := make(map[string]bool)
	for _, param := range params.Content {
		name := field(param, "name")
		if name == nil || (name.Value != "tenantId" && name.Value != "subjectId") || seen[name.Value] {
			fail(fmt.Errorf("unexpected or duplicate inventory query parameter"))
		}
		seen[name.Value] = true
		schema := field(param, "schema")
		fieldType := field(schema, "type")
		if fieldType == nil || fieldType.Value != "string" {
			fail(fmt.Errorf("inventory query ID must be a string"))
		}
		minLength := field(schema, "minLength")
		if minLength == nil {
			schema.Content = append(schema.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "minLength"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "1"})
		} else if minLength.Tag != "!!int" || minLength.Value != "1" {
			fail(fmt.Errorf("inventory query ID has incompatible minimum length"))
		}
		required := field(param, "required")
		if required == nil {
			param.Content = append(param.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "required"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
		} else if required.Tag != "!!bool" || required.Value != "true" {
			fail(fmt.Errorf("inventory query parameter has incompatible required setting"))
		}
	}
	if len(seen) != 2 {
		fail(fmt.Errorf("inventory query must have both IDs"))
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
	for _, file := range set.File {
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
	if len(seen) != 2 {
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
