//go:build linux || freebsd

package main

import (
	"context"
	"encoding/json"
	"io"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func reportNodeRouteStageReceipt(ctx context.Context, receiver v1.RoutedReceiptServiceClient,
	permit domain.RouteStagePermit, out io.Writer,
	prepare func(func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error),
) error {
	permitRaw, err := json.Marshal(permit)
	if err != nil {
		return err
	}
	proof, err := prepare(func(ctx context.Context) ([]byte, error) {
		reply, err := receiver.ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: permitRaw})
		if err != nil {
			return nil, err
		}
		return reply.Artifact, nil
	})
	if err != nil {
		return err
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return err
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
