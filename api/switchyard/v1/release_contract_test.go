package v1

import (
	"os"
	"reflect"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestReleaseOpenAPIRequiresExactlyOneValidPrecondition(t *testing.T) {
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
					MinLength int    `yaml:"minLength"`
					Pattern   string `yaml:"pattern"`
					Enum      []any  `yaml:"enum"`
				} `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	schema := document.Components.Schemas["switchyard.v1.SubmitIntentRequest"]
	if schema.AdditionalProperties == nil || *schema.AdditionalProperties || len(schema.OneOf) != 2 || !reflect.DeepEqual(schema.OneOf[0].Required, []string{"createIfAbsent"}) || !reflect.DeepEqual(schema.OneOf[1].Required, []string{"expectedRevision"}) {
		t.Fatalf("precondition schema: %#v", schema)
	}
	if !reflect.DeepEqual(schema.Properties["createIfAbsent"].Enum, []any{true}) {
		t.Fatal("creation must be true")
	}
	pattern, err := regexp.Compile(schema.Properties["expectedRevision"].Pattern)
	if err != nil || !pattern.MatchString("1") || pattern.MatchString("0") || pattern.MatchString("01") || pattern.MatchString("-1") {
		t.Fatal("revision pattern")
	}
	for _, name := range []string{"tenantId", "resourceId", "requestId", "idempotencyKey", "intentJson"} {
		if schema.Properties[name].MinLength != 1 {
			t.Fatalf("%s must be nonempty", name)
		}
	}
}
