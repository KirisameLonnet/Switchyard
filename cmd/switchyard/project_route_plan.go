package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"switchyard/internal/compiler"
)

func runProjectRoutePlan(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard project-route-plan --tenant TENANT --plan FILE --plan-hash SHA256 --node NODE --namespace NAMESPACE --platform linux|opnsense")
	flags := flag.NewFlagSet("project-route-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tenant, file, hash, node, namespace, platform singleArgument
	required := []struct {
		name string
		arg  *singleArgument
	}{
		{"tenant", &tenant}, {"plan", &file}, {"plan-hash", &hash}, {"node", &node}, {"namespace", &namespace}, {"platform", &platform},
	}
	for _, item := range required {
		flags.Var(item.arg, item.name, "")
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return usage
	}
	for _, item := range required {
		if !item.arg.set {
			return usage
		}
	}
	content, err := readCompiledPlan(file.value)
	if err != nil {
		return err
	}
	scope := compiler.StagedRouteScope{
		RouteScope: compiler.RouteScope{NodeID: node.value, NamespaceID: namespace.value},
		Platform:   compiler.RoutePlatform(platform.value),
	}
	var header struct {
		Schema string `json:"schemaVersion"`
	}
	if json.Unmarshal(content, &header) != nil {
		return compiler.ErrInvalidPlan
	}
	if header.Schema == compiler.MixedRoutePlanSchema {
		var projection any
		switch scope.Platform {
		case compiler.RoutePlatformLinux:
			projection, err = compiler.VerifyLinuxHostArtifact(content, tenant.value, node.value, namespace.value, hash.value)
		case compiler.RoutePlatformOPNsense:
			projection, err = compiler.ProjectOPNsenseRouteArtifact(content, tenant.value, node.value, namespace.value, hash.value)
		default:
			return compiler.ErrInvalidPlan
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(projection)
	}
	artifact, err := compiler.ProjectStagedRouteNodeArtifact(content, tenant.value, scope, hash.value)
	if err != nil {
		return err
	}
	_, err = out.Write(append(artifact, '\n'))
	return err
}
