package v1

import (
	"os"
	"testing"

	annotations "google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"gopkg.in/yaml.v3"
)

func TestWorkQueryRequiredFieldsInDescriptorAndOpenAPI(t *testing.T) {
	fields := (&GetCommitWorkRequest{}).ProtoReflect().Descriptor().Fields()
	for _, name := range []protoreflect.Name{"tenant_id", "resource_id", "work_id"} {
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
		Paths map[string]struct {
			Get struct {
				Parameters []struct {
					Name     string `yaml:"name"`
					In       string `yaml:"in"`
					Required bool   `yaml:"required"`
					Schema   struct {
						Type      string `yaml:"type"`
						MinLength int    `yaml:"minLength"`
					} `yaml:"schema"`
				} `yaml:"parameters"`
			} `yaml:"get"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	params := document.Paths["/v1/commit-work"].Get.Parameters
	seen := map[string]bool{}
	for _, p := range params {
		if p.In != "query" || !p.Required || p.Schema.Type != "string" || p.Schema.MinLength != 1 || seen[p.Name] {
			t.Fatal("invalid work query contract")
		}
		seen[p.Name] = true
	}
	if len(seen) != 3 || !seen["tenantId"] || !seen["resourceId"] || !seen["workId"] {
		t.Fatal("missing work query parameters")
	}
}
