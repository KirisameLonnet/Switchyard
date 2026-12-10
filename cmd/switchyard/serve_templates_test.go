package main

import (
	"path/filepath"
	"testing"
)

func TestNativeServeConfigTemplatesParse(t *testing.T) {
	for name, component := range map[string]serveComponent{
		"serve.json":             componentAll,
		"serve-api.json":         componentAPI,
		"serve-compiler.json":    componentCompiler,
		"serve-coordinator.json": componentCoordinator,
	} {
		path := filepath.Join("..", "..", "deploy", "native", "etc", "switchyard", name)
		if _, err := readServeComponentConfig(path, component); err != nil {
			t.Fatalf("%s for %s: %v", name, component, err)
		}
	}
}
