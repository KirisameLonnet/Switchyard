package v1

import (
	"os"
	"testing"

	annotations "google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"gopkg.in/yaml.v3"
)

func TestPreviewRequiredDescriptorAndOpenAPI(t *testing.T) {
	fields := (&PreviewIntentRequest{}).ProtoReflect().Descriptor().Fields()
	for _, name := range []protoreflect.Name{"tenant_id", "resource_id", "candidate"} {
		field := fields.ByName(name)
		if field == nil {
			t.Fatalf("missing field %s", name)
		}
		behaviors, ok := proto.GetExtension(field.Options(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
		if !ok || len(behaviors) != 1 || behaviors[0] != annotations.FieldBehavior_REQUIRED {
			t.Fatalf("field %s is not required", name)
		}
	}
	for name, kind := range map[protoreflect.Name]protoreflect.Kind{"expected_revision": protoreflect.Uint64Kind, "create_if_absent": protoreflect.BoolKind} {
		field := fields.ByName(name)
		if field == nil || field.Kind() != kind || proto.HasExtension(field.Options(), annotations.E_FieldBehavior) {
			t.Fatalf("invalid alternative preview precondition %s", name)
		}
	}
	data, err := os.ReadFile("../../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Components struct {
			Schemas map[string]struct {
				Required             []string `yaml:"required"`
				AdditionalProperties *bool    `yaml:"additionalProperties"`
				OneOf                []struct {
					Required []string `yaml:"required"`
				} `yaml:"oneOf"`
				Properties map[string]struct {
					Type      string `yaml:"type"`
					MinLength int    `yaml:"minLength"`
					MaxLength int    `yaml:"maxLength"`
					Pattern   string `yaml:"pattern"`
					Enum      []any  `yaml:"enum"`
				} `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	schema := document.Components.Schemas["switchyard.v1.PreviewIntentRequest"]
	if schema.AdditionalProperties == nil || *schema.AdditionalProperties {
		t.Fatal("preview permits extra fields")
	}
	required := map[string]bool{}
	for _, name := range schema.Required {
		if required[name] {
			t.Fatal("duplicate required field")
		}
		required[name] = true
	}
	if len(required) != 3 {
		t.Fatal("wrong preview required fields")
	}
	for _, name := range []string{"tenantId", "resourceId", "candidate"} {
		field := schema.Properties[name]
		maximum := 1024
		if name == "candidate" {
			maximum = 699052
		}
		if !required[name] || field.Type != "string" || field.MinLength != 1 || field.MaxLength != maximum {
			t.Fatalf("invalid preview field %s", name)
		}
	}
	revision := schema.Properties["expectedRevision"]
	if revision.Type != "string" || revision.Pattern != "^[1-9][0-9]*$" {
		t.Fatal("invalid preview revision schema")
	}
	create := schema.Properties["createIfAbsent"]
	if create.Type != "boolean" || len(create.Enum) != 1 || create.Enum[0] != true || len(schema.OneOf) != 2 {
		t.Fatal("invalid preview creation schema")
	}
	preconditions := map[string]bool{}
	for _, alternative := range schema.OneOf {
		if len(alternative.Required) != 1 {
			t.Fatal("preview requires exactly one precondition")
		}
		preconditions[alternative.Required[0]] = true
	}
	if !preconditions["expectedRevision"] || !preconditions["createIfAbsent"] {
		t.Fatal("wrong preview precondition alternatives")
	}
}
