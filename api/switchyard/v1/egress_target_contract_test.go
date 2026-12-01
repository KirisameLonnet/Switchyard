package v1

import (
	"gopkg.in/yaml.v3"
	"os"
	"testing"
)

func TestEgressTargetContractPinsSourceAndScopedCandidates(t *testing.T) {
	var doc struct {
		Paths map[string]struct {
			Get struct {
				Parameters []struct {
					Name     string
					Required bool
				}
			}
		}
		Components struct {
			Schemas map[string]struct {
				Additional *bool `yaml:"additionalProperties"`
				OneOf      []any `yaml:"oneOf"`
				Properties map[string]struct {
					Pattern  string
					MinItems int `yaml:"minItems"`
					MaxItems int `yaml:"maxItems"`
				}
			}
		}
	}
	raw, err := os.ReadFile("../../openapi.yaml")
	if err != nil || yaml.Unmarshal(raw, &doc) != nil {
		t.Fatal("cannot read target OpenAPI")
	}
	params := doc.Paths["/v1/egress-target"].Get.Parameters
	if len(params) != 2 {
		t.Fatal("target scope lost")
	}
	for _, p := range params {
		if !p.Required || p.Name != "tenantId" && p.Name != "egressId" {
			t.Fatal("optional target scope")
		}
	}
	for _, name := range []string{"PreviewEgressTargetRequest", "SubmitEgressTargetRequest"} {
		s := doc.Components.Schemas["switchyard.v1."+name]
		if s.Additional == nil || *s.Additional || len(s.OneOf) != 2 {
			t.Fatal("target CAS ambiguity")
		}
	}
	input := doc.Components.Schemas["switchyard.v1.EgressTargetInput"].Properties
	if input["generation"].Pattern != "^[1-9][0-9]*$" || input["digest"].Pattern != "^[0-9a-f]{64}$" {
		t.Fatal("source pin contract lost")
	}
	config := doc.Components.Schemas["switchyard.v1.EgressTargetConfig"].Properties
	if config["targets"].MinItems != 1 || config["targets"].MaxItems != 2 {
		t.Fatal("family bound lost")
	}
}
