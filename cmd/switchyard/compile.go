package main

import (
	"errors"
	"flag"
	"io"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func runCompile(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard compile --tenant TENANT --compiler-version VERSION --intent FILE --intent-version VERSION --inventory FILE --inventory-version VERSION --capabilities FILE --capabilities-version VERSION --rule-sources FILE --rule-sources-version VERSION")
	flags := flag.NewFlagSet("compile", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tenant, compilerVersion singleArgument
	flags.Var(&tenant, "tenant", "")
	flags.Var(&compilerVersion, "compiler-version", "")
	inputs := []struct {
		name    string
		kind    domain.SnapshotKind
		file    singleArgument
		version singleArgument
	}{
		{name: "intent", kind: domain.SnapshotIntent},
		{name: "inventory", kind: domain.SnapshotInventory},
		{name: "capabilities", kind: domain.SnapshotCapabilities},
		{name: "rule-sources", kind: domain.SnapshotSources},
	}
	for i := range inputs {
		input := &inputs[i]
		flags.Var(&input.file, input.name, "")
		flags.Var(&input.version, input.name+"-version", "")
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !tenant.set || !compilerVersion.set {
		return usage
	}
	snapshots := make([]domain.Snapshot, 0, len(inputs))
	for _, input := range inputs {
		if !input.file.set || !input.version.set {
			return usage
		}
		snapshot, err := loadIntentSnapshot(input.version.value, input.file.value)
		if err != nil {
			return err
		}
		snapshot.Kind = input.kind
		snapshots = append(snapshots, snapshot)
	}
	artifact, _, err := compiler.CompileArtifact(tenant.value, compilerVersion.value, snapshots)
	if err != nil {
		return err
	}
	_, err = out.Write(append(artifact, '\n'))
	return err
}
