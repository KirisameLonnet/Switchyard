//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

type nodePreparationConfig struct {
	NFTPath  string              `json:"nftPath"`
	PlanHash string              `json:"planHash"`
	Lease    linuxnft.BlockLease `json:"lease"`
}

func runNodePrepare(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard node-prepare --config FILE --plan FILE")
	flags := flag.NewFlagSet("node-prepare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, planFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&planFile, "plan", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !planFile.set {
		return usage
	}
	var config nodePreparationConfig
	if err := readAuthorizeInput(configFile.value, &config, 16<<10); err != nil {
		return errors.New("invalid private node preparation configuration")
	}
	program, err := loadBlockPlan(planFile.value, config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	observation, err := linuxnft.PrepareBlock(ctx, config.NFTPath, config.Lease, program)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		PlanHash string `json:"planHash"`
		linuxnft.BlockPreparation
	}{PlanHash: config.PlanHash, BlockPreparation: observation})
}

func loadBlockPlan(path string, config nodePreparationConfig) (domain.LinuxBlockProgram, error) {
	empty := domain.LinuxBlockProgram{}
	artifact, err := openIntentFile(path)
	if err != nil {
		return empty, compiler.ErrInvalidPlan
	}
	defer artifact.Close()
	info, err := artifact.Stat()
	const maxPlanBytes = 8 << 20
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxPlanBytes {
		return empty, compiler.ErrInvalidPlan
	}
	raw, err := io.ReadAll(io.LimitReader(artifact, maxPlanBytes+1))
	if err != nil || len(raw) > maxPlanBytes {
		return empty, compiler.ErrInvalidPlan
	}
	lease := config.Lease
	return compiler.VerifyLinuxBlockArtifact(raw, lease.TenantID, lease.NodeID, lease.Namespace, config.PlanHash)
}
