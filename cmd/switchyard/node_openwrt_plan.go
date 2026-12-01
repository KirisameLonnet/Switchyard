package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type nodeOpenWrtConfig struct {
	Authority      blockAuthorityConfig       `json:"authority"`
	Scope          domain.NodeRecoveryScope   `json:"scope"`
	Lease          domain.OpenWrtForwardLease `json:"lease"`
	OperationID    string                     `json:"operationId"`
	TargetRevision uint64                     `json:"targetRevision,omitempty"`
}

type nodeOpenWrtAssignment struct {
	Permit      domain.InitialBlockPermit              `json:"permit"`
	Artifact    compiler.OpenWrtBlockNodeArtifact      `json:"artifact"`
	Predecessor *domain.SignedOpenWrtBlockInstallation `json:"predecessor,omitempty"`
}

type nodeOpenWrtRoutedAssignment struct {
	Permit      domain.InitialBlockPermit             `json:"permit"`
	Artifact    compiler.OpenWrtRoutedNodeArtifact    `json:"artifact"`
	Predecessor domain.SignedOpenWrtBlockInstallation `json:"predecessor"`
}

type nodeOpenWrtReader struct {
	config    nodeOpenWrtConfig
	authority *etcd.NodeBlockAuthority
	intent    *clientv3.Client
}

func openNodeOpenWrtAssignment(ctx context.Context, path string) (*nodeOpenWrtReader, func(), error) {
	var config nodeOpenWrtConfig
	if readAuthorizeInput(path, &config, 256<<10) != nil || !config.Lease.Valid() || config.OperationID == "" || config.Authority.Intent.Root == "" {
		return nil, nil, errors.New("invalid private OpenWrt node configuration")
	}
	authority, intent, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return nil, nil, err
	}
	return &nodeOpenWrtReader{config: config, authority: authority, intent: intent}, closeAuthority, nil
}

func (r *nodeOpenWrtReader) read(ctx context.Context) (nodeOpenWrtAssignment, error) {
	var empty nodeOpenWrtAssignment
	config := r.config
	scope := config.Scope
	var assigned domain.InitialBlockAssignment
	var err error
	if config.TargetRevision == 0 {
		assigned, err = r.authority.Read(ctx, r.intent, config.Authority.Intent.Root, scope.TenantID, scope.NodeID, scope.NamespaceID, config.OperationID)
	} else {
		assigned, err = r.authority.ReadOpenWrtSuccessor(ctx, r.intent, config.Authority.Intent.Root, scope.TenantID, scope.NodeID, scope.NamespaceID, config.OperationID, config.TargetRevision)
	}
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
	return nodeOpenWrtAssignment{Permit: p, Artifact: artifact, Predecessor: assigned.OpenWrtPredecessor}, nil
}

func (r *nodeOpenWrtReader) readRouted(ctx context.Context) (nodeOpenWrtRoutedAssignment, error) {
	var empty nodeOpenWrtRoutedAssignment
	config := r.config
	scope := config.Scope
	assigned, err := r.authority.ReadOpenWrtSuccessor(ctx, r.intent, config.Authority.Intent.Root, scope.TenantID, scope.NodeID,
		scope.NamespaceID, config.OperationID, config.TargetRevision)
	if err != nil {
		return empty, err
	}
	p := assigned.Permit
	if p.Platform != domain.InitialBlockOpenWrtRouted || p.LeaseID != config.Lease.LeaseID || assigned.OpenWrtPredecessor == nil {
		return empty, errors.Join(etcd.ErrBlockRelease, errors.New("routed permit did not match the requested platform and lease"))
	}
	artifact, err := compiler.VerifyScopedOpenWrtRoutedArtifact(assigned.Artifact, scope, p.PlanHash)
	if err != nil || artifact.Plan.Capability.Preparation.Program.Lease != config.Lease {
		return empty, errors.Join(etcd.ErrBlockRelease, errors.New("routed projection did not match the requested native lease"))
	}
	return nodeOpenWrtRoutedAssignment{Permit: p, Artifact: artifact, Predecessor: *assigned.OpenWrtPredecessor}, nil
}

func runNodeOpenWrtPlan(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-openwrt-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path singleArgument
	var routed bool
	flags.Var(&path, "config", "")
	flags.BoolVar(&routed, "routed", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !path.set {
		return errors.New("usage: switchyard node-openwrt-plan --config FILE [--routed]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	reader, closeAuthority, err := openNodeOpenWrtAssignment(ctx, path.value)
	if err != nil {
		return err
	}
	defer closeAuthority()
	if routed {
		assigned, err := reader.readRouted(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(assigned)
	}
	assigned, err := reader.read(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(assigned)
}

func (r *nodeOpenWrtReader) readPolicy(ctx context.Context) (domain.InitialBlockPermit, compiler.OpenWrtPolicyCapabilities, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	c := r.config
	scope := c.Scope
	a, err := r.authority.ReadOpenWrtPolicy(ctx, r.intent, c.Authority.Intent.Root, scope.TenantID, scope.NodeID, scope.NamespaceID, c.OperationID, c.TargetRevision)
	if err != nil {
		return a.Permit, empty, err
	}
	if a.Permit.Platform != domain.InitialBlockOpenWrtPolicy || a.Permit.LeaseID != c.Lease.LeaseID {
		return a.Permit, empty, etcd.ErrBlockRelease
	}
	artifact, err := compiler.VerifyScopedOpenWrtPolicyArtifact(a.Artifact, scope, a.Permit.PlanHash)
	if err != nil || artifact.Plan.Model.Lease != c.Lease {
		return a.Permit, empty, etcd.ErrBlockRelease
	}
	return a.Permit, artifact.Plan, nil
}
