package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"switchyard/internal/backup"
)

// runETCDBackup takes one snapshot cycle for both authoritative clusters. The
// configuration file holds only paths and endpoints; credentials and the
// destination stay outside the repository.
func runETCDBackup(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("etcd-backup", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "private backup configuration file")
	if err := flags.Parse(args); err != nil || *path == "" || flags.NArg() != 0 {
		return errors.New("usage: switchyard etcd-backup --config FILE")
	}
	var config backup.Config
	if err := readAuthorizeInput(*path, &config, 64<<10); err != nil {
		return errors.New("invalid backup configuration")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, err := backup.Run(ctx, config, backup.ExecRunner{}, time.Now())
	if encodeErr := json.NewEncoder(out).Encode(result); encodeErr != nil {
		return errors.New("cannot write backup result")
	}
	return err
}
