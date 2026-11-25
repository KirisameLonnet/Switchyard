package main

import (
	"testing"

	"gopkg.in/yaml.v3"
)

const testWorkQuery = `
paths:
  /v1/commit-work:
    get:
      parameters:
        - name: tenantId
          schema: {type: string}
        - name: resourceId
          schema: {type: string}
        - name: workId
          schema: {type: string}
`

func TestAugmentWorkQuery(t *testing.T) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(testWorkQuery), &doc); err != nil {
		t.Fatal(err)
	}
	root := doc.Content[0]
	if err := requiredQueryParameters(root, "/v1/commit-work", []string{"tenantId", "resourceId", "workId"}); err != nil {
		t.Fatal(err)
	}
	if err := augmentWorkQuery(root, "/v1/commit-work"); err != nil {
		t.Fatal(err)
	}
	params := field(field(field(field(root, "paths"), "/v1/commit-work"), "get"), "parameters")
	for _, param := range params.Content {
		name, schema := field(param, "name").Value, field(param, "schema")
		if field(param, "required").Value != "true" || field(schema, "minLength").Value != "1" {
			t.Fatal("required or minimum missing")
		}
		if name == "workId" {
			if pattern := field(schema, "pattern"); pattern == nil || pattern.Value != "^work-[0-9a-f]{64}$" {
				t.Fatal("missing work ID pattern")
			}
		} else if max := field(schema, "maxLength"); max == nil || max.Tag != "!!int" || max.Value != "1024" {
			t.Fatal("missing work scope maximum")
		}
	}
	if err := augmentWorkQuery(root, "/v1/commit-work"); err != nil {
		t.Fatal("matching preexisting constraints should be accepted")
	}
	// A generator change with a contradictory constraint must fail closed.
	schema := field(params.Content[0], "schema")
	field(schema, "maxLength").Value = "2048"
	if err := augmentWorkQuery(root, "/v1/commit-work"); err == nil {
		t.Fatal("incompatible maximum accepted")
	}
	field(schema, "maxLength").Value = "1024"
	field(field(params.Content[2], "schema"), "pattern").Value = ".*"
	if err := augmentWorkQuery(root, "/v1/commit-work"); err == nil {
		t.Fatal("incompatible work ID pattern accepted")
	}
}
