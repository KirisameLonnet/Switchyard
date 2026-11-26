package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/domain"
)

type routeStageAssignRequest struct {
	Scope    domain.NodeRecoveryScope `json:"scope"`
	Platform string                   `json:"platform"`
	Release  domain.RouteStageRelease `json:"release"`
}

type routeStageIssueRequest struct {
	Assignment  domain.RouteStageAssignment `json:"assignment"`
	Stage       domain.NativeStage          `json:"stage"`
	OperationID string                      `json:"operationId"`
	TTLSeconds  uint32                      `json:"ttlSeconds"`
}

func runRouteStageAuthority(command string, args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard " + command + " --config FILE --input FILE")
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, input singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&input, "input", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !input.set {
		return usage
	}
	var config blockAuthorityConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private authority configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	switch command {
	case "assign-route-stages":
		var request routeStageAssignRequest
		if readAuthorizeInput(input.value, &request, 128<<10) != nil {
			return domain.ErrRouteStagePermit
		}
		assignment, err := store.AssignRouteStages(ctx, request.Scope, request.Platform, request.Release)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(assignment)
	case "issue-route-stage":
		var request routeStageIssueRequest
		if readAuthorizeInput(input.value, &request, 128<<10) != nil {
			return domain.ErrRouteStagePermit
		}
		permit, err := store.IssueRouteStage(ctx, request.Assignment, request.Stage, request.OperationID, time.Duration(request.TTLSeconds)*time.Second)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(permit)
	case "claim-route-stage":
		var permit domain.RouteStagePermit
		if readAuthorizeInput(input.value, &permit, 128<<10) != nil {
			return domain.ErrRouteStagePermit
		}
		projected, err := store.ClaimRouteStage(ctx, permit)
		if err != nil {
			return err
		}
		_, err = out.Write(append(projected, '\n'))
		return err
	case "record-route-stage-receipt":
		var receipt domain.SignedRouteStageReceipt
		if readAuthorizeInput(input.value, &receipt, 128<<10) != nil {
			return domain.ErrRouteStageReceipt
		}
		return store.RecordRouteStageReceipt(ctx, receipt)
	default:
		return usage
	}
}
