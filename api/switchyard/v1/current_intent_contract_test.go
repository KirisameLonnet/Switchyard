package v1

import (
	"os"
	"testing"

	annotations "google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"gopkg.in/yaml.v3"
)

func TestCurrentIntentQueryRequiredDescriptorAndOpenAPI(t *testing.T) {
	fields := (&GetCurrentIntentRequest{}).ProtoReflect().Descriptor().Fields()
	for _, name := range []protoreflect.Name{"tenant_id", "resource_id"} {
		field := fields.ByName(name)
		if field == nil {
			t.Fatalf("missing field %s", name)
		}
		behaviors, ok := proto.GetExtension(field.Options(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
		if !ok || len(behaviors) != 1 || behaviors[0] != annotations.FieldBehavior_REQUIRED {
			t.Fatalf("field %s is not required", name)
		}
	}
	revision := fields.ByName("revision")
	if revision == nil || !revision.HasOptionalKeyword() || revision.Kind() != protoreflect.Uint64Kind {
		t.Fatal("expected optional exact uint64 publication revision")
	}
	data, err := os.ReadFile("../../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]struct {
			Get struct {
				Parameters []struct {
					Name     string `yaml:"name"`
					In       string `yaml:"in"`
					Required bool   `yaml:"required"`
					Schema   struct {
						Type      string `yaml:"type"`
						MinLength int    `yaml:"minLength"`
						MaxLength int    `yaml:"maxLength"`
						Pattern   string `yaml:"pattern"`
					} `yaml:"schema"`
				} `yaml:"parameters"`
			} `yaml:"get"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	params := document.Paths["/v1/current-intent"].Get.Parameters
	seen := map[string]bool{}
	for _, p := range params {
		if p.In != "query" || p.Schema.Type != "string" || seen[p.Name] {
			t.Fatal("invalid current intent query contract")
		}
		if p.Name == "revision" {
			if p.Required || p.Schema.Pattern != "^[1-9][0-9]{0,19}$" {
				t.Fatal("invalid optional exact revision query")
			}
		} else if !p.Required || p.Schema.MinLength != 1 || p.Schema.MaxLength != 1024 {
			t.Fatal("invalid query scope")
		}
		seen[p.Name] = true
	}
	if len(seen) != 3 || !seen["tenantId"] || !seen["resourceId"] || !seen["revision"] {
		t.Fatal("missing current intent query parameters")
	}
}
