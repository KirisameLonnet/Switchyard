//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"
)

func runNodeRoutedObservation(command string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path singleArgument
	flags.Var(&path, "config", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !path.set {
		return errors.New("usage: switchyard " + command + " --config FILE")
	}
	var config nodeRoutedWatchConfig
	if !readRoutedWatchConfig(path.value, &config) {
		return errors.New("invalid private routed node configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	observe := config.ObserveRouted
	if command == "node-routed-resume" {
		observe = config.ResumeRouted
	}
	result, err := observe(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
