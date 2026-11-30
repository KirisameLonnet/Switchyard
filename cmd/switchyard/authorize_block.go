package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/domain"
)

type blockAuthorityConfig struct {
	Intent         serveETCD             `json:"etcd"`
	Recovery       serveRecovery         `json:"recoveryAuthority"`
	ReleaseObjects *releaseObjectsConfig `json:"releaseObjects,omitempty"`
}

func runAuthorizeNodePlan(command string, args []string) error {
	usage := errors.New("usage: switchyard " + command + " --config FILE --permit FILE")
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, permitFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&permitFile, "permit", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !permitFile.set {
		return usage
	}
	var config blockAuthorityConfig
	var block domain.InitialBlockPermit
	var routed domain.RoutedPlanPermit
	var pf domain.OPNsensePlanPermit
	var binding domain.RoleBindingPlanPermit
	var permit any = &block
	var permitLimit int64 = 16 << 10
	switch command {
	case "authorize-routed":
		permit = &routed
	case "authorize-opnsense":
		permit, permitLimit = &pf, 256<<10
	case "authorize-binding":
		permit = &binding
	}
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil ||
		readAuthorizeInput(permitFile.value, permit, permitLimit) != nil || config.Intent.Root == "" {
		return errors.New("invalid private node authorization input")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	objects, err := openReleaseObjects(config.ReleaseObjects)
	if err != nil {
		return err
	}
	if objects != nil {
		defer objects.CloseIdleConnections()
		store = store.WithReleaseObjects(objects)
	}
	switch command {
	case "authorize-routed":
		return store.IssueRoutedPlan(ctx, routed)
	case "authorize-opnsense":
		return store.IssueOPNsensePlan(ctx, pf)
	case "authorize-binding":
		return store.IssueRoleBindingPlan(ctx, binding)
	default:
		return store.IssueInitialBlockPermit(ctx, block)
	}
}
