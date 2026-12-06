package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestPFContinuationRejectionStructuredLogs(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant-1", NodeID: "node-opn", NamespaceID: "root"}

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	logPFContinuationRejection(
		context.Background(),
		"peer-activation-not-ready",
		formatEtcdNodeScope(scope, "subject", "dev-1"),
		"work-abc-123",
		domain.ErrPFRetainedPeerNotReady,
	)

	var rec map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &rec); err != nil {
		t.Fatalf("unmarshal log: %v (%s)", err, buf.String())
	}
	if rec["code"] != string(domain.ErrPFRetainedPeerNotReady) {
		t.Fatalf("code = %v, want %s", rec["code"], domain.ErrPFRetainedPeerNotReady)
	}
	if rec["reason"] != "peer-activation-not-ready" {
		t.Fatalf("reason = %v, want peer-activation-not-ready", rec["reason"])
	}
	if rec["scope"] != "tenant=tenant-1/node=node-opn/namespace=root/subject=dev-1" {
		t.Fatalf("scope = %v", rec["scope"])
	}
	if rec["operationId"] != "work-abc-123" {
		t.Fatalf("operationId = %v, want work-abc-123", rec["operationId"])
	}
}

func TestRouteStagePermitRejectionStructuredLogs(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant-1", NodeID: "node-opn", NamespaceID: "root"}
	assignment := domain.RouteStageAssignment{
		Scope: scope,
		Release: domain.RouteStageRelease{
			WorkID: "work-rel-77",
		},
	}

	t.Run("IssueRouteStage precheck rejection emits structured log", func(t *testing.T) {
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })

		var store *Store
		_, err := store.IssueRouteStage(context.Background(), assignment, domain.ActivateIngress, "op-issue-9", 30*time.Second)
		if !errors.Is(err, domain.ErrRouteStagePermit) {
			t.Fatalf("err = %v, want ErrRouteStagePermit", err)
		}

		var rec map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &rec); err != nil {
			t.Fatalf("unmarshal log: %v (%s)", err, buf.String())
		}
		if rec["code"] != "route-stage-permit-rejected" {
			t.Fatalf("code = %v, want route-stage-permit-rejected", rec["code"])
		}
		if rec["reason"] != "input-validation" {
			t.Fatalf("reason = %v, want input-validation", rec["reason"])
		}
		if rec["scope"] != "tenant=tenant-1/node=node-opn/namespace=root/stage=activate-ingress" {
			t.Fatalf("scope = %v", rec["scope"])
		}
		if rec["operationId"] != "op-issue-9" {
			t.Fatalf("operationId = %v, want op-issue-9", rec["operationId"])
		}
		if rec["workId"] != "work-rel-77" {
			t.Fatalf("workId = %v, want work-rel-77", rec["workId"])
		}
	})

	t.Run("ClaimRouteStage precheck rejection emits structured log without credentials", func(t *testing.T) {
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })

		var store *Store
		permit := domain.RouteStagePermit{
			Assignment:  assignment,
			Target:      domain.RouteStageIdentity{Scope: scope, Stage: domain.ProtectIngress},
			OperationID: "op-claim-5",
		}
		_, err := store.ClaimRouteStage(context.Background(), permit)
		if !errors.Is(err, domain.ErrRouteStagePermit) {
			t.Fatalf("err = %v, want ErrRouteStagePermit", err)
		}

		raw := buf.String()
		var rec map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &rec); err != nil {
			t.Fatalf("unmarshal log: %v (%s)", err, raw)
		}
		if rec["code"] != "route-stage-permit-rejected" || rec["reason"] != "permit-precheck" {
			t.Fatalf("unexpected code/reason: %v", rec)
		}
		if rec["scope"] != "tenant=tenant-1/node=node-opn/namespace=root/stage=protect-ingress" {
			t.Fatalf("scope = %v", rec["scope"])
		}
		if rec["operationId"] != "op-claim-5" {
			t.Fatalf("operationId = %v, want op-claim-5", rec["operationId"])
		}
	})

	t.Run("sanitizer strips control chars and secrets are never logged", func(t *testing.T) {
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })

		secretErr := errors.New("credential=top-secret-token privateKey=abc")
		logRouteStagePermitRejection(context.Background(), "route stage permit issue rejected", "issue-transaction",
			scope, domain.ActivateIngress, "op-bad\nsecret=1", "work-1", secretErr, 12*time.Millisecond)

		raw := buf.String()
		for _, forbidden := range []string{"top-secret-token", "privateKey=abc", "secret=1"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("permit log leaked sensitive content %q: %s", forbidden, raw)
			}
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &rec); err != nil {
			t.Fatalf("unmarshal log: %v (%s)", err, raw)
		}
		if rec["code"] != "route-stage-permit-unavailable" || rec["reason"] != "issue-transaction" || rec["operationId"] != "" {
			t.Fatalf("unexpected sanitized log record: %v", rec)
		}
	})
}
