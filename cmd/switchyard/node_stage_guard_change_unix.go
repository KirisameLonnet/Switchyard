//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"encoding/json"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func routeStageGuardAuthorizer(receiver v1.RoutedReceiptServiceClient, action string) func(context.Context, domain.SignedRouteStageReceipt, *domain.RouteStageGuardChange) (domain.RouteStageGuardChange, []byte, error) {
	return func(ctx context.Context, proof domain.SignedRouteStageReceipt,
		change *domain.RouteStageGuardChange,
	) (domain.RouteStageGuardChange, []byte, error) {
		var empty domain.RouteStageGuardChange
		raw, err := json.Marshal(proof)
		if err != nil {
			return empty, nil, err
		}
		if change == nil {
			reply, err := receiver.PrepareRouteStageGuardChange(ctx, &v1.PrepareRouteStageGuardChangeRequest{SignedReceipt: raw, Action: action})
			if err != nil {
				return empty, nil, err
			}
			var issued domain.RouteStageGuardChange
			if len(reply.Change) > 8<<10 || json.Unmarshal(reply.Change, &issued) != nil || !issued.Valid() {
				return empty, nil, domain.ErrRouteStagePermit
			}
			canonical, err := json.Marshal(issued)
			if err != nil || !bytes.Equal(canonical, reply.Change) {
				return empty, nil, domain.ErrRouteStagePermit
			}
			return issued, reply.Artifact, nil
		}
		encoded, err := json.Marshal(change)
		if err != nil {
			return empty, nil, err
		}
		reply, err := receiver.ClaimRouteStageGuardChange(ctx, &v1.ClaimRouteStageGuardChangeRequest{SignedReceipt: raw, Change: encoded})
		if err != nil {
			return empty, nil, err
		}
		return *change, reply.Artifact, nil
	}
}
