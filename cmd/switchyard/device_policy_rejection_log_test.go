package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestDevicePolicyRejectionStructuredLogs(t *testing.T) {
	subject := domain.RoleBindingSubject{
		TenantID:       "tenant-1",
		NodeID:         "node-home",
		IngressPointID: "lan",
		SubjectID:      "dev-laptop",
	}

	cases := []struct {
		name        string
		action      string
		scope       string
		operationID string
		err         error
		wantCode    string
		wantReason  string
	}{
		{
			name:        "open rejected by continuation inactive",
			action:      "open",
			scope:       devicePolicySubjectScope(subject, "root"),
			operationID: "",
			err:         controller.RejectCompilation(domain.ErrPFContinuationInactive),
			wantCode:    "PLAN_REJECTED",
			wantReason:  string(domain.ErrPFContinuationInactive),
		},
		{
			name:        "prepare rejected by revision conflict with operationId",
			action:      "prepare",
			scope:       devicePolicySubjectScope(subject, "root"),
			operationID: "op-prepare-42",
			err:         controller.ErrRevisionConflict,
			wantCode:    "DEVICE_POLICY_CHANGED",
			wantReason:  "revision-conflict",
		},
		{
			name:        "preview rejected with preparationId as operationId",
			action:      "preview",
			scope:       devicePolicyTargetScope("tenant-1", "target-node-home"),
			operationID: "prep-99",
			err:         controller.ErrForbidden,
			wantCode:    "PERMISSION_DENIED",
			wantReason:  "forbidden",
		},
		{
			name:        "unknown error redacts credentials and private key",
			action:      "submit",
			scope:       devicePolicyTargetScope("tenant-1", "target-node-home"),
			operationID: "op-submit-7",
			err:         errors.New("dial failed: token=secret-bearer-xyz password=my-pass " + "-----BEGIN " + "PRIVATE KEY-----"),
			wantCode:    "DEVICE_POLICY_UNAVAILABLE",
			wantReason:  "unavailable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			mapped := devicePolicyRejection(context.Background(), tc.action, tc.scope, tc.operationID, tc.err)
			if mapped == nil {
				t.Fatal("expected mapped error")
			}

			raw := buf.String()
			for _, forbidden := range []string{"secret-bearer-xyz", "my-pass", "BEGIN PRIVATE KEY"} {
				if strings.Contains(raw, forbidden) {
					t.Fatalf("device policy log leaked sensitive content %q: %s", forbidden, raw)
				}
			}

			var rec map[string]any
			if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &rec); err != nil {
				t.Fatalf("unmarshal log: %v (%s)", err, raw)
			}
			if rec["action"] != tc.action {
				t.Fatalf("action = %v, want %s", rec["action"], tc.action)
			}
			if rec["code"] != tc.wantCode {
				t.Fatalf("code = %v, want %s", rec["code"], tc.wantCode)
			}
			if rec["reason"] != tc.wantReason {
				t.Fatalf("reason = %v, want %s", rec["reason"], tc.wantReason)
			}
			if rec["scope"] != tc.scope {
				t.Fatalf("scope = %v, want %s", rec["scope"], tc.scope)
			}
			if rec["operationId"] != tc.operationID {
				t.Fatalf("operationId = %v, want %s", rec["operationId"], tc.operationID)
			}
		})
	}
}
