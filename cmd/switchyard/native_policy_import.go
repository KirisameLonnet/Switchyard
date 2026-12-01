package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"switchyard/internal/compiler"
)

type nativePolicyImportConfig struct {
	compiler.NativeImportRequest
	SourceFile     string `json:"sourceFile"`
	BaseIntentFile string `json:"baseIntentFile"`
}

func runImportNativePolicy(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("import-native-policy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file singleArgument
	flags.Var(&file, "config", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !file.set {
		return errors.New("usage: switchyard import-native-policy --config PRIVATE_FILE")
	}
	var config nativePolicyImportConfig
	if readAuthorizeInput(file.value, &config, 128<<10) != nil {
		return errors.New("invalid private native-import configuration")
	}
	source, err := readPrivateBootstrapFile(config.SourceFile, compiler.MaxNativeImportBytes)
	if err != nil {
		return errors.New("cannot read the selected private native source")
	}
	defer clear(source)
	base, err := readPrivateBootstrapFile(config.BaseIntentFile, compiler.MaxIntentSnapshotBytes)
	if err != nil {
		return errors.New("cannot read the private base intent")
	}
	proposal, err := compiler.PrepareNativePolicyImport(config.NativeImportRequest, source, base)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(proposal)
}
