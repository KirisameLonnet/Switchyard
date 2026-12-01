package v1

import (
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestObjectLibraryOpenAPIHasScopeAndExclusiveValues(t *testing.T) {
	var doc struct {
		Paths map[string]struct {
			Get struct {
				Parameters []struct {
					Name     string
					Required bool
				}
			}
		} `yaml:"paths"`
		Components struct {
			Schemas map[string]struct {
				Additional *bool `yaml:"additionalProperties"`
				OneOf      []any `yaml:"oneOf"`
				Properties map[string]struct {
					Pattern  string
					MaxItems int `yaml:"maxItems"`
				}
			}
		}
	}
	raw, err := os.ReadFile("../../openapi.yaml")
	if err != nil || yaml.Unmarshal(raw, &doc) != nil {
		t.Fatal("cannot read object library OpenAPI")
	}
	params := doc.Paths["/v1/object-library"].Get.Parameters
	if len(params) != 2 {
		t.Fatal("object query lost exact scope")
	}
	for _, param := range params {
		if !param.Required || param.Name != "tenantId" && param.Name != "libraryId" {
			t.Fatalf("invalid object query parameter: %+v", param)
		}
	}
	for _, name := range []string{"PreviewObjectLibraryRequest", "SubmitObjectLibraryRequest"} {
		schema := doc.Components.Schemas["switchyard.v1."+name]
		if schema.Additional == nil || *schema.Additional || len(schema.OneOf) != 2 || schema.Properties["expectedRevision"].Pattern != "^[1-9][0-9]*$" {
			t.Fatalf("request lost strict CAS contract: %s", name)
		}
	}
	member := doc.Components.Schemas["switchyard.v1.ObjectLibraryAddressMember"]
	if member.Additional == nil || *member.Additional || len(member.OneOf) != 2 {
		t.Fatal("prefix and group references are no longer exclusive")
	}
	if doc.Components.Schemas["switchyard.v1.ObjectLibraryAddressGroup"].Properties["members"].MaxItems != 4096 {
		t.Fatal("bounded library contract was lost")
	}
}
