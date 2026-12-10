//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type offlineReportClient struct {
	v1.RoutedReceiptServiceClient
	permit domain.RouteStagePermit
}

func (c offlineReportClient) CurrentRouteStage(context.Context, *v1.CurrentRouteStageRequest,
	...grpc.CallOption,
) (*v1.CurrentRouteStageResponse, error) {
	raw, err := json.Marshal(c.permit)
	if err != nil {
		return nil, err
	}
	return &v1.CurrentRouteStageResponse{Permit: raw, Recorded: true}, nil
}

func (c offlineReportClient) RecordRouteStageObservation(context.Context, *v1.RecordRouteStageObservationRequest,
	...grpc.CallOption,
) (*v1.RecordRouteStageObservationResponse, error) {
	return &v1.RecordRouteStageObservationResponse{}, nil
}

func TestFollowedActivationReportCarriesOfflineRestoreMarker(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"}
	permit := offlineReportPermit(scope)
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	config := nodeStageFollowConfig{scope: scope, platform: "linux",
		handlers: []nodeStageHandler{{stage: domain.ActivateIngress,
			observe: func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey,
				func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
			) (domain.SignedRouteStageObservation, error) {
				return domain.SignedRouteStageObservation{}, nil
			}}},
		offlineRestore: func(operationID string, _ ed25519.PrivateKey) *nodeStageOfflineRestore {
			if operationID != permit.OperationID {
				return nil
			}
			return &nodeStageOfflineRestore{WorkID: "work-" + strings.Repeat("a", 64), Revision: 7,
				PlanHash: strings.Repeat("b", 64), GuardDigest: strings.Repeat("c", 64),
				ClassifierDigest: strings.Repeat("d", 64), ObservedAt: "2026-12-10T00:00:00Z"}
		}}
	var replay nodeStageFailureReplay
	last := map[domain.NativeStage]nodeStageEvent{}
	for range 2 {
		if err := followNodeRouteStagePass(t.Context(), offlineReportClient{permit: permit}, config, nil,
			last, encoder, &replay); err != nil {
			t.Fatal(err)
		}
	}
	if lines := bytes.Count(output.Bytes(), []byte("\n")); lines != 1 {
		t.Fatalf("stable offline report was emitted %d times: %s", lines, output.String())
	}
	var event nodeStageEvent
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Stage != domain.ActivateIngress || event.State != "observed" || event.OfflineRestore == nil ||
		event.OfflineRestore.Revision != 7 || event.OfflineRestore.GuardDigest != strings.Repeat("c", 64) {
		t.Fatalf("normal reconciliation report lost the offline restore marker: %s", output.String())
	}
}

func offlineReportPermit(scope domain.NodeRecoveryScope) domain.RouteStagePermit {
	assignment := domain.RouteStageAssignment{Scope: scope, Platform: "linux", AuthorityID: "authority", Epoch: "epoch-1",
		AuthorityGeneration: 1, Fence: 1, Release: domain.RouteStageRelease{ResourceID: "policy",
			WorkID: "work-" + strings.Repeat("a", 64), Revision: 7, InputGeneration: 1,
			PlanHash: strings.Repeat("b", 64), ArtifactDigest: strings.Repeat("c", 64)},
		ProjectedArtifactDigest: strings.Repeat("d", 64)}
	return domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
		Target: domain.RouteStageIdentity{Scope: scope, Platform: "linux", StepID: strings.Repeat("e", 64),
			Stage: domain.ActivateIngress, ProgramDigest: strings.Repeat("f", 64)},
		AttemptFence: 1, OperationID: "offline-op",
		IssuedAt:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano),
		ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)}
}

func TestFollowedActivationInstallsLocalPolicyOnce(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"}
	permit := offlineReportPermit(scope)
	var installed int
	config := nodeStageFollowConfig{scope: scope, platform: "linux",
		handlers: []nodeStageHandler{{stage: domain.ActivateIngress,
			observe: func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey,
				func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
			) (domain.SignedRouteStageObservation, error) {
				return domain.SignedRouteStageObservation{}, nil
			}}},
		installLocal: func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey) error {
			installed++
			return nil
		},
		localInstalls: &nodeStageLocalInstalls{}}
	var output bytes.Buffer
	var replay nodeStageFailureReplay
	last := map[domain.NativeStage]nodeStageEvent{}
	for range 2 {
		if err := followNodeRouteStagePass(t.Context(), offlineReportClient{permit: permit}, config, nil,
			last, json.NewEncoder(&output), &replay); err != nil {
			t.Fatal(err)
		}
	}
	if installed != 1 {
		t.Fatalf("local policy installed %d times for a stable activation", installed)
	}
	if !strings.Contains(output.String(), `"localPolicy":"installed"`) {
		t.Fatalf("local policy installation was not reported: %s", output.String())
	}
}

func TestFollowedActivationReportsLocalPolicyFailure(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"}
	permit := offlineReportPermit(scope)
	var output bytes.Buffer
	config := nodeStageFollowConfig{scope: scope, platform: "linux",
		handlers: []nodeStageHandler{{stage: domain.ActivateIngress,
			observe: func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey,
				func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
			) (domain.SignedRouteStageObservation, error) {
				return domain.SignedRouteStageObservation{}, nil
			}}},
		installLocal: func(context.Context, domain.RouteStagePermit, ed25519.PrivateKey) error {
			return errors.New("selector group mismatch")
		}}
	var replay nodeStageFailureReplay
	if err := followNodeRouteStagePass(t.Context(), offlineReportClient{permit: permit}, config, nil,
		map[domain.NativeStage]nodeStageEvent{}, json.NewEncoder(&output), &replay); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"state":"local-policy-failed"`) {
		t.Fatalf("local policy failure was hidden: %s", output.String())
	}
}
