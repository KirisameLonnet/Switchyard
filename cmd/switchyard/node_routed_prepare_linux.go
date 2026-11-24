//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"reflect"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/platform/linuxnft"
	"switchyard/internal/platform/linuxroute"
)

type nodeRoutedPreparationConfig struct {
	nodeRoutedPlanConfig
	NFTPath     string               `json:"nftPath"`
	Leases      linuxnft.RoutedLease `json:"leases"`
	ReturnTable uint32               `json:"returnTable"`
}

type nodeRoutedPreparation struct {
	PlanHash  string                       `json:"planHash"`
	NodeFence uint64                       `json:"nodeFence"`
	Revision  uint64                       `json:"revision"`
	NFT       linuxnft.RoutedPreparation   `json:"nft"`
	Routes    linuxroute.RoutedObservation `json:"routes"`
}

func runNodeRoutedPrepare(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard node-routed-prepare --config FILE")
	flags := flag.NewFlagSet("node-routed-prepare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile singleArgument
	flags.Var(&configFile, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set {
		return usage
	}
	var config nodeRoutedPreparationConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Authority.Intent.Root == "" {
		return errors.New("invalid private routed preparation configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	authority, client, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	read := func() (etcd.RoutedAssignment, error) {
		return authority.ReadRoutedPlan(ctx, client, config.Authority.Intent.Root, config.Request)
	}
	assignment, err := read()
	if err != nil {
		return err
	}
	program := assignment.Artifact.Plan.Program
	nft, err := linuxnft.PrepareRouted(ctx, config.NFTPath, config.Request.TenantID, config.Leases, program)
	if err != nil {
		return err
	}
	lease := config.Leases.Prerouting
	routes, err := linuxroute.InspectProgram(ctx, program, lease.Device, lease.Inode, config.ReturnTable)
	if err != nil {
		return err
	}
	current, err := read()
	if err != nil || !reflect.DeepEqual(current, assignment) {
		return etcd.ErrRoutedPermit
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, config.Leases, nft.Generation); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(nodeRoutedPreparation{PlanHash: assignment.Permit.PlanHash,
		NodeFence: assignment.Permit.NodeFence, Revision: assignment.Permit.TargetRevision, NFT: nft, Routes: routes})
}
