package v1

import (
	"os"
	"testing"

	annotations "google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"gopkg.in/yaml.v3"
)

func TestRoleBindingContractHasExplicitScopePresenceAndPreconditions(t *testing.T) {
	for _, message := range []proto.Message{&GetRoleBindingRequest{}, &PreviewRoleBindingRequest{}, &SubmitRoleBindingRequest{}} {
		fields := message.ProtoReflect().Descriptor().Fields()
		for _, name := range []protoreflect.Name{"tenant_id", "node_id", "ingress_point_id", "subject_id"} {
			field := fields.ByName(name)
			if field == nil {
				t.Fatalf("missing scoped field %s", name)
			}
			behaviors, ok := proto.GetExtension(field.Options(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
			if !ok || len(behaviors) != 1 || behaviors[0] != annotations.FieldBehavior_REQUIRED {
				t.Fatalf("scope field %s is optional", name)
			}
		}
	}
	managed := (&RoleBindingConfig{}).ProtoReflect().Descriptor().Fields().ByName("managed")
	if managed == nil || !managed.HasPresence() {
		t.Fatal("missing managed can silently mean unbind")
	}
	var doc struct {
		Paths map[string]struct {
			Get struct {
				Parameters []struct {
					Name     string `yaml:"name"`
					Required bool   `yaml:"required"`
				}
			} `yaml:"get"`
		} `yaml:"paths"`
		Components struct {
			Schemas map[string]struct {
				Additional *bool `yaml:"additionalProperties"`
				OneOf      []any `yaml:"oneOf"`
				Properties map[string]struct {
					Pattern string `yaml:"pattern"`
					Enum    []any  `yaml:"enum"`
				} `yaml:"properties"`
			}
		} `yaml:"components"`
	}
	raw, err := os.ReadFile("../../openapi.yaml")
	if err != nil || yaml.Unmarshal(raw, &doc) != nil {
		t.Fatal("cannot read generated binding OpenAPI")
	}
	parameters := doc.Paths["/v1/role-binding"].Get.Parameters
	if len(parameters) != 4 {
		t.Fatal("binding query lost full scope")
	}
	for _, parameter := range parameters {
		if !parameter.Required {
			t.Fatalf("binding query parameter %s is optional", parameter.Name)
		}
	}
	for _, name := range []string{"PreviewRoleBindingRequest", "SubmitRoleBindingRequest"} {
		schema := doc.Components.Schemas["switchyard.v1."+name]
		if schema.Additional == nil || *schema.Additional || len(schema.OneOf) != 2 || schema.Properties["expectedRevision"].Pattern != "^[1-9][0-9]*$" {
			t.Fatalf("binding request %s lost strict preconditions", name)
		}
	}
	config := doc.Components.Schemas["switchyard.v1.RoleBindingConfig"]
	if config.Additional == nil || *config.Additional || len(config.OneOf) != 2 {
		t.Fatal("binding config lost explicit managed/unmanaged shape")
	}
}
