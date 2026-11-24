package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/admininit"
)

type bootstrapConfig struct {
	AdminSocket    string `json:"adminSocket"`
	PostgresDSN    string `json:"postgresDSN"`
	RequestKeyFile string `json:"requestKeyFile"`
}

func runInitAdmin(args []string, stdin *os.File, out io.Writer) error {
	flags := flag.NewFlagSet("init-admin", flag.ContinueOnError)
	configPath := flags.String("config", "", "private bootstrap configuration file")
	username := flags.String("username", "", "first administrator username")
	seal := flags.Bool("seal", false, "seal a completed initialization without reading credentials")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *configPath == "" || *seal == (*username != "") {
		return errors.New("usage: switchyard init-admin --config FILE {--username USER|--seal}")
	}
	raw, err := readPrivateBootstrapFile(*configPath, 16<<10)
	if err != nil {
		return errors.New("cannot read private bootstrap configuration")
	}
	var config bootstrapConfig
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil || decoder.Decode(new(any)) != io.EOF || config.PostgresDSN == "" {
		return errors.New("invalid bootstrap configuration")
	}
	key, err := readPrivateBootstrapFile(config.RequestKeyFile, 32)
	if err != nil || len(key) != 32 {
		return errors.New("invalid bootstrap request key")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, config.PostgresDSN)
	if err != nil {
		return errors.New("cannot configure bootstrap database")
	}
	defer pool.Close()
	bootstrap, err := admininit.NewBootstrap(config.AdminSocket, postgres.NewBootstrapLedger(pool), key)
	clear(key)
	if err != nil {
		return err
	}
	if *seal {
		return bootstrap.SealCompleted(ctx)
	}
	password, err := readBootstrapPassword(stdin)
	if err != nil {
		return err
	}
	defer clear(password)
	identity, err := bootstrap.Initialize(ctx, *username, string(password))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, identity)
	return err
}

func readBootstrapPassword(in *os.File) ([]byte, error) {
	info, err := in.Stat()
	if err != nil || (!info.Mode().IsRegular() && info.Mode()&os.ModeNamedPipe == 0) ||
		(info.Mode().IsRegular() && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("provide the password on stdin through a private file or pipe")
	}
	// The maximum password length is 72 bytes, plus an optional CRLF.
	raw, err := io.ReadAll(io.LimitReader(in, 75))
	if err != nil || len(raw) > 74 {
		clear(raw)
		return nil, errors.New("invalid bootstrap password input")
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r")), nil
}

func readPrivateBootstrapFile(path string, maxBytes int64) ([]byte, error) {
	file, err := openIntentFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("bootstrap input requires a private regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		clear(data)
		return nil, errors.New("bootstrap input exceeds its size limit")
	}
	return data, nil
}
