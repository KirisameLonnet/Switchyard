//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/telemetry/pfstage"
)

func readNodeRouteStagePermit(ctx context.Context, receiver v1.RoutedReceiptServiceClient, input singleArgument,
	scope domain.NodeRecoveryScope, platform string, stage domain.NativeStage, refresh bool,
) (domain.RouteStagePermit, error) {
	var permit domain.RouteStagePermit
	if input.set {
		if readAuthorizeInput(input.value, &permit, 128<<10) != nil {
			return permit, domain.ErrRouteStagePermit
		}
	} else {
		current, err := discoverNodeRouteStage(ctx, receiver, scope, platform, stage)
		if err != nil {
			return permit, err
		}
		if refresh && !current.Recorded {
			return permit, domain.ErrRouteStageObservation
		}
		return current.Permit, nil
	}
	if !permit.Valid() || permit.Target.Stage != stage || permit.Target.Platform != platform || permit.Target.Scope != scope {
		return domain.RouteStagePermit{}, domain.ErrRouteStagePermit
	}
	return permit, nil
}

func discoverNodeRouteStage(ctx context.Context, receiver v1.RoutedReceiptServiceClient,
	scope domain.NodeRecoveryScope, platform string, stage domain.NativeStage,
) (domain.RouteStageCurrent, error) {
	var empty domain.RouteStageCurrent
	current, err := receiver.CurrentRouteStage(ctx, &v1.CurrentRouteStageRequest{Stage: string(stage)})
	if err != nil {
		return empty, err
	}
	var permit domain.RouteStagePermit
	if len(current.Permit) > 128<<10 || json.Unmarshal(current.Permit, &permit) != nil ||
		!permit.Valid() || permit.Target.Stage != stage || permit.Target.Platform != platform || permit.Target.Scope != scope {
		return empty, domain.ErrRouteStagePermit
	}
	raw, err := json.Marshal(permit)
	if err != nil || !bytes.Equal(raw, current.Permit) {
		return empty, domain.ErrRouteStagePermit
	}
	return domain.RouteStageCurrent{Permit: permit, Recorded: current.Recorded}, nil
}

const routeStageFailureReportTimeout = 3 * time.Second

func reportNodeRouteStageReceipt(ctx context.Context, receiver v1.RoutedReceiptServiceClient,
	permit domain.RouteStagePermit, out io.Writer,
	prepare func(context.Context, func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error),
	reportFailure reportNodeStageFailure,
) (resultErr error) {
	ctx, finish := pfstage.Begin(ctx, permit, "node")
	defer func() { finish(resultErr) }()
	permitRaw, err := json.Marshal(permit)
	if err != nil {
		return err
	}
	proof, prepareErr := prepare(ctx, func(ctx context.Context) ([]byte, error) {
		defer pfstage.Step(ctx, pfstage.Claim)()
		reply, err := receiver.ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: permitRaw})
		if err != nil {
			return nil, err
		}
		return reply.Artifact, nil
	})
	if prepareErr != nil && proof.Receipt.FailureCode == "" {
		return prepareErr
	}
	pfstage.Observe(ctx, proof.Receipt.ObservedAt)
	step := pfstage.Step(ctx, pfstage.PrepareReceipt)
	raw, err := json.Marshal(proof)
	step()
	if err != nil {
		return errors.Join(prepareErr, err)
	}
	if proof.Receipt.FailureCode != "" {
		if reportFailure != nil && permit.Assignment.PFContinuation != (domain.PFRouteContinuation{}) {
			return errors.Join(prepareErr, reportFailure(ctx, proof, raw))
		}
		report, cancel := context.WithTimeout(context.WithoutCancel(ctx), routeStageFailureReportTimeout)
		defer cancel()
		_, err := receiver.RecordRouteStageReceipt(report, &v1.RecordRouteStageReceiptRequest{SignedReceipt: raw})
		return errors.Join(prepareErr, err)
	}
	if _, err := receiver.RecordRouteStageReceipt(ctx, &v1.RecordRouteStageReceiptRequest{SignedReceipt: raw}); err != nil {
		return err
	}
	_, err = out.Write(append(raw, '\n'))
	return err
}

func reportNodeRouteStageObservation(ctx context.Context, receiver v1.RoutedReceiptServiceClient, out io.Writer,
	observe func(func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error)) (domain.SignedRouteStageObservation, error),
) error {
	sample, err := observe(func(ctx context.Context, proof domain.SignedRouteStageReceipt) ([]byte, error) {
		raw, err := json.Marshal(proof)
		if err != nil {
			return nil, err
		}
		reply, err := receiver.ClaimRouteStageObservation(ctx, &v1.ClaimRouteStageObservationRequest{SignedReceipt: raw})
		if err != nil {
			return nil, err
		}
		return reply.Artifact, nil
	})
	if err != nil {
		var conflict *agent.ObservedRouteStageConflict
		if errors.As(err, &conflict) {
			raw, err := json.Marshal(conflict.Proof)
			if err != nil {
				return err
			}
			if _, err := receiver.RecordRouteStageConflict(ctx, &v1.RecordRouteStageConflictRequest{SignedConflict: raw}); err != nil {
				return err
			}
			if _, err := out.Write(append(raw, '\n')); err != nil {
				return err
			}
			return conflict
		}
		return err
	}
	raw, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	if _, err := receiver.RecordRouteStageObservation(ctx, &v1.RecordRouteStageObservationRequest{SignedObservation: raw}); err != nil {
		return err
	}
	_, err = out.Write(append(raw, '\n'))
	return err
}

// reportSignedNodeRouteStageObservation records one already-signed observation
// without re-running the measurement/claim chain. Used by the OpenWrt
// readiness burst so all three keys commit within a second of the common
// measurement.
func reportSignedNodeRouteStageObservation(ctx context.Context, receiver v1.RoutedReceiptServiceClient, out io.Writer,
	sample domain.SignedRouteStageObservation,
) error {
	raw, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	if _, err := receiver.RecordRouteStageObservation(ctx, &v1.RecordRouteStageObservationRequest{SignedObservation: raw}); err != nil {
		return err
	}
	_, err = out.Write(append(raw, '\n'))
	return err
}
