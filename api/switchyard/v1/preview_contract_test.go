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
	for _, name := range []protoreflect.Name{"tenant_id", "resource_id", "expected_revision", "candidate"} {
		field := fields.ByName(name)
		if field == nil {
			t.Fatalf("missing field %s", name)
		}
		behaviors, ok := proto.GetExtension(field.Options(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
		if !ok || len(behaviors) != 1 || behaviors[0] != annotations.FieldBehavior_REQUIRED {
			t.Fatalf("field %s is not required", name)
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
				Properties           map[string]struct {
					Type      string `yaml:"type"`
					MinLength int    `yaml:"minLength"`
					MaxLength int    `yaml:"maxLength"`
					Pattern   string `yaml:"pattern"`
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
	if len(required) != 4 {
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
	if !required["expectedRevision"] || revision.Type != "string" || revision.Pattern != "^[1-9][0-9]*$" {
		t.Fatal("invalid preview revision schema")
	}
}
