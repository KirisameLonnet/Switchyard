//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type pfFailureReceiptClient struct {
	v1.RoutedReceiptServiceClient
	sent   [][]byte
	result error
}

func (c *pfFailureReceiptClient) RecordRouteStageReceipt(_ context.Context, req *v1.RecordRouteStageReceiptRequest, _ ...grpc.CallOption) (*v1.RecordRouteStageReceiptResponse, error) {
	c.sent = append(c.sent, req.GetSignedReceipt())
	return &v1.RecordRouteStageReceiptResponse{}, c.result
}

func TestPFActivationFailureReplayAcknowledgesExactJournal(t *testing.T) {
	path, proof, key, raw := pendingPFActivationFailureFixture(t)
	receiver := &pfFailureReceiptClient{result: status.Error(codes.Unavailable, "partition")}
	var executor nodeStageFailureReplay
	if err := executor.send(t.Context(), receiver, path, key, proof, raw, false); status.Code(err) != codes.Unavailable {
		t.Fatalf("first report: %v", err)
	}
	scope := proof.Receipt.Permit.Target.Scope
	if !executor.drain(t.Context(), receiver, path, scope, key) || executor.delay != time.Second || len(receiver.sent) != 1 {
		t.Fatal("executor skipped the first backoff")
	}
	executor.retryAt = time.Now().Add(-time.Millisecond)
	if !executor.drain(t.Context(), receiver, path, scope, key) || executor.delay != 2*time.Second {
		t.Fatal("failed retry did not double backoff")
	}
	receiver.result = nil
	var restarted nodeStageFailureReplay
	if restarted.drain(t.Context(), receiver, path, scope, key) {
		t.Fatal("acknowledged failure still pending")
	}
	if len(receiver.sent) != 3 || !bytes.Equal(receiver.sent[0], raw) || !bytes.Equal(receiver.sent[1], raw) ||
		!bytes.Equal(receiver.sent[2], raw) {
		t.Fatal("restart did not replay the original signed failure verbatim")
	}
	assertPFActivationFailureJournalCleared(t, path)
}

func TestPFActivationFailureReplayClearsOnlyExplicitSupersession(t *testing.T) {
	path, proof, key, raw := pendingPFActivationFailureFixture(t)
	scope := proof.Receipt.Permit.Target.Scope
	receiver := &pfFailureReceiptClient{result: status.Error(codes.Aborted, "unclassified compare race")}
	var executor nodeStageFailureReplay
	if !executor.drain(t.Context(), receiver, path, scope, key) {
		t.Fatal("unclassified rejection discarded a signed failure")
	}
	outcome, err := status.New(codes.Aborted, "superseded").WithDetails(&errdetails.ErrorInfo{
		Domain: "switchyard", Reason: domain.PFActivationFailureSupersededReason,
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.result = outcome.Err()
	executor.retryAt = time.Now().Add(-time.Millisecond)
	if executor.drain(t.Context(), receiver, path, scope, key) || len(receiver.sent) != 2 ||
		!bytes.Equal(receiver.sent[1], raw) {
		t.Fatal("superseded failure was not removed after exact replay")
	}
	assertPFActivationFailureJournalCleared(t, path)
}

func assertPFActivationFailureJournalCleared(t *testing.T, directory string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(directory, "pf-activation-failure.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("pending journal still exists: %v", err)
	}
}

func pendingPFActivationFailureFixture(t *testing.T) (string, domain.SignedRouteStageReceipt, ed25519.PrivateKey, []byte) {
	t.Helper()
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node-" + strings.Repeat("2", 64), NamespaceID: "root"}
	digest, local := strings.Repeat("a", 64), strings.Repeat("b", 64)
	assignment := domain.RouteStageAssignment{Scope: scope, Platform: "opnsense", AuthorityID: "authority", Epoch: "epoch",
		AuthorityGeneration: 1, Fence: 2, ExpectedRevision: 1, ProjectedArtifactDigest: digest, PredecessorDigest: digest,
		Release: domain.RouteStageRelease{ResourceID: "mesh", WorkID: "work-" + digest, Revision: 1, InputGeneration: 1, PlanHash: digest, ArtifactDigest: digest},
		PFContinuation: domain.PFRouteContinuation{InputGeneration: 2, PlanHash: local, RetainedMeshDigest: digest,
			LocalRelease: domain.RouteStageRelease{ResourceID: domain.EnrolledPolicyTargetResourceID(scope), WorkID: "work-" + local,
				Revision: 1, InputGeneration: 1, PlanHash: local, ArtifactDigest: local}}}
	now := time.Now().UTC()
	permit := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment, AttemptFence: 1, OperationID: "failed-activate",
		Target: domain.RouteStageIdentity{Scope: scope, Platform: assignment.Platform, Stage: domain.ActivateIngress,
			StepID: digest, ProgramDigest: digest},
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339Nano), ExpiresAt: now.Add(-time.Second).Format(time.RFC3339Nano)}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit,
		ObservedAt: now.Format(time.RFC3339Nano), FailureCode: domain.OPNsenseActivationDeadline,
		FailureSummary: domain.OPNsenseActivationFailureSummary(domain.OPNsenseActivationDeadline)}, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "pf-activation-failure.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return directory, proof, key, raw
}
