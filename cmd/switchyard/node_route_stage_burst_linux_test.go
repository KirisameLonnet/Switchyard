//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

// burstUploadReceiver fails one RecordRouteStageObservation upload and keeps
// the rest, mirroring a single hung controller write during the burst.
type burstUploadReceiver struct {
	v1.RoutedReceiptServiceClient
	failOn   int
	err      error
	attempts int
	recorded []string
}

func (r *burstUploadReceiver) RecordRouteStageObservation(ctx context.Context, in *v1.RecordRouteStageObservationRequest,
	opts ...grpc.CallOption,
) (*v1.RecordRouteStageObservationResponse, error) {
	var observation domain.SignedRouteStageObservation
	if err := json.Unmarshal(in.SignedObservation, &observation); err != nil {
		return nil, err
	}
	if r.failOn == r.attempts {
		r.attempts++
		return nil, r.err
	}
	r.attempts++
	r.recorded = append(r.recorded, observation.Observation.OperationID)
	return &v1.RecordRouteStageObservationResponse{}, nil
}

func TestNodeRouteStageBurstKeepsUploadingAfterOneFailedRecord(t *testing.T) {
	stages := []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress}
	var permits []domain.RouteStagePermit
	var observations []domain.SignedRouteStageObservation
	observedAt := time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	for _, stage := range stages {
		permits = append(permits, domain.RouteStagePermit{OperationID: "burst-op-" + string(stage)})
		observations = append(observations, domain.SignedRouteStageObservation{
			Observation: domain.RouteStageObservation{OperationID: "burst-op-" + string(stage), ObservedAt: observedAt},
		})
	}
	uploadErr := errors.New("record route stage observation")
	receiver := &burstUploadReceiver{failOn: 1, err: uploadErr}
	var events []nodeStageEvent
	firstErr := recordNodeRouteStageBurstObservations(context.Background(), receiver, stages, permits, observations,
		[]error{nil, nil, nil},
		func(stage domain.NativeStage, event nodeStageEvent) error {
			if event.Stage != stage {
				t.Fatalf("event stage %s escaped %s", event.Stage, stage)
			}
			events = append(events, event)
			return nil
		})
	if !errors.Is(firstErr, uploadErr) {
		t.Fatalf("the failed upload must be returned after the loop: %v", firstErr)
	}
	if want := []string{"burst-op-prepare-egress", "burst-op-protect-ingress"}; !slices.Equal(receiver.recorded, want) {
		t.Fatalf("the surviving keys must still land in order: %v", receiver.recorded)
	}
	if len(events) != len(stages) {
		t.Fatalf("every key must emit one event: %d", len(events))
	}
	for i, event := range events {
		switch i {
		case 1:
			if event.State != "unavailable" || event.reason != uploadErr.Error() || event.OperationID != permits[1].OperationID {
				t.Fatalf("the failed key must emit unavailable with its reason: %+v", event)
			}
		default:
			if event.State != "observed" || event.OperationID != permits[i].OperationID {
				t.Fatalf("key %d must stay observed: %+v", i, event)
			}
		}
	}
}
