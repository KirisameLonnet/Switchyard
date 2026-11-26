package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type nodeOpenWrtConfig struct {
	Authority   blockAuthorityConfig       `json:"authority"`
	Scope       domain.NodeRecoveryScope   `json:"scope"`
	Lease       domain.OpenWrtForwardLease `json:"lease"`
	OperationID string                     `json:"operationId"`
}

type nodeOpenWrtAssignment struct {
	Permit   domain.InitialBlockPermit         `json:"permit"`
	Artifact compiler.OpenWrtBlockNodeArtifact `json:"artifact"`
}

func openNodeOpenWrtAssignment(ctx context.Context, path string) (func(context.Context) (nodeOpenWrtAssignment, error), func(), error) {
	var config nodeOpenWrtConfig
	if readAuthorizeInput(path, &config, 256<<10) != nil || !config.Lease.Valid() || config.OperationID == "" || config.Authority.Intent.Root == "" {
		return nil, nil, errors.New("invalid private OpenWrt node configuration")
	}
	authority, intent, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return nil, nil, err
	}
	read := func(ctx context.Context) (nodeOpenWrtAssignment, error) {
		var empty nodeOpenWrtAssignment
		scope := config.Scope
		assigned, err := authority.Read(ctx, intent, config.Authority.Intent.Root, scope.TenantID, scope.NodeID, scope.NamespaceID, config.OperationID)
		if err != nil {
			return empty, err
		}
		p := assigned.Permit
		if p.Platform != domain.InitialBlockOpenWrtFW4 || p.LeaseID != config.Lease.LeaseID {
			return empty, etcd.ErrBlockRelease
		}
		artifact, err := compiler.VerifyScopedOpenWrtBlockArtifact(assigned.Artifact, scope.TenantID, scope.NodeID, scope.NamespaceID, p.PlanHash)
		if err != nil || artifact.Plan.Program.Lease != config.Lease {
			return empty, etcd.ErrBlockRelease
		}
		return nodeOpenWrtAssignment{Permit: p, Artifact: artifact}, nil
	}
	return read, closeAuthority, nil
}

func runNodeOpenWrtPlan(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path singleArgument
	flags.Var(&path, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !path.set {
		return errors.New("usage: switchyard node-openwrt-plan --config FILE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	read, closeAuthority, err := openNodeOpenWrtAssignment(ctx, path.value)
	if err != nil {
		return err
	}
	defer closeAuthority()
	assigned, err := read(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(assigned)
}
