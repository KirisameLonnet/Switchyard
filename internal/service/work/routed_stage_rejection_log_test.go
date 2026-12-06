package work

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type stubRouteStageAuthority struct {
	RoutedReceiptWriter
	claimErr error
}

func (s stubRouteStageAuthority) ClaimRouteStage(context.Context, domain.RouteStagePermit) ([]byte, error) {
	return nil, s.claimErr
}

func (stubRouteStageAuthority) RecordRouteStageReceipt(context.Context, domain.SignedRouteStageReceipt) error {
	return nil
}

func validTestPermit(scope domain.NodeRecoveryScope, stage domain.NativeStage, opID string) []byte {
	now := time.Now().UTC()
	digest := strings.Repeat("a", 64)
	permit := domain.RouteStagePermit{
		SchemaVersion: domain.RouteStagePermitVersion,
		Assignment: domain.RouteStageAssignment{
			AuthorityID:         "auth-1",
			Epoch:               "epoch-1",
			AuthorityGeneration: 1,
			Fence:               1,
			Scope:               scope,
			Platform:            "opnsense",
			Release: domain.RouteStageRelease{
				ResourceID:      "policy-1",
				Revision:        1,
				InputGeneration: 1,
				WorkID:          "work-" + digest,
				PlanHash:        digest,
				ArtifactDigest:  digest,
			},
			ProjectedArtifactDigest: digest,
		},
		Target: domain.RouteStageIdentity{
			Scope:         scope,
			Platform:      "opnsense",
			Stage:         stage,
			StepID:        digest,
			ProgramDigest: digest,
		},
		OperationID:  opID,
		AttemptFence: 1,
		IssuedAt:     now.Add(-5 * time.Second).Format(time.RFC3339Nano),
		ExpiresAt:    now.Add(30 * time.Second).Format(time.RFC3339Nano),
	}
	raw, _ := json.Marshal(permit)
	return raw
}

func TestClaimRouteStageRejectionStructuredLogs(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant-1", NodeID: "node-opn", NamespaceID: "root"}

	t.Run("authority rejection logs code reason scope operationId", func(t *testing.T) {
		svc := &RoutedReceiptService{
			enrolledStage: func(context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error) {
				return scope, stubRouteStageAuthority{claimErr: domain.ErrRouteStagePermit}, nil
			},
		}

		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })

		_, err := svc.ClaimRouteStage(context.Background(), &v1.ClaimRouteStageRequest{
			Permit: validTestPermit(scope, domain.ActivateIngress, "op-claim-42"),
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("grpc code = %v, want FailedPrecondition", status.Code(err))
		}

		var rec map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &rec); err != nil {
			t.Fatalf("unmarshal log: %v (%s)", err, buf.String())
		}
		if rec["code"] != codes.FailedPrecondition.String() {
			t.Fatalf("code = %v, want %s", rec["code"], codes.FailedPrecondition.String())
		}
		if rec["reason"] != "authority-claim" {
			t.Fatalf("reason = %v, want authority-claim", rec["reason"])
		}
		if rec["scope"] != "tenant=tenant-1/node=node-opn/namespace=root/stage=activate-ingress" {
			t.Fatalf("scope = %v", rec["scope"])
		}
		if rec["operationId"] != "op-claim-42" {
			t.Fatalf("operationId = %v, want op-claim-42", rec["operationId"])
		}
	})

	t.Run("invalid permit payload does not leak credentials", func(t *testing.T) {
		svc := &RoutedReceiptService{
			enrolledStage: func(context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error) {
				return scope, stubRouteStageAuthority{}, nil
			},
		}

		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })

		_, err := svc.ClaimRouteStage(context.Background(), &v1.ClaimRouteStageRequest{
			Permit: []byte(`{"token":"secret-node-token-999","privateKey":"-----BEGIN \" + \"PRIVATE KEY-----"}`),
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("grpc code = %v, want InvalidArgument", status.Code(err))
		}

		raw := buf.String()
		for _, forbidden := range []string{"secret-node-token-999", "BEGIN PRIVATE KEY"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("claim rejection log leaked sensitive data %q: %s", forbidden, raw)
			}
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &rec); err != nil {
			t.Fatalf("unmarshal log: %v (%s)", err, raw)
		}
		if rec["code"] != codes.InvalidArgument.String() || rec["reason"] != "permit-validation" {
			t.Fatalf("unexpected log record: %v", rec)
		}
		if rec["scope"] != "tenant=tenant-1/node=node-opn/namespace=root" {
			t.Fatalf("scope = %v", rec["scope"])
		}
		if rec["operationId"] != "" {
			t.Fatalf("operationId = %v, want empty", rec["operationId"])
		}
	})
}
