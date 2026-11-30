//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

type bindingWatchReceiptClient struct {
	v1.RoutedReceiptServiceClient
	permit            domain.RoleBindingPlanPermit
	receipt           []byte
	unavailable       bool
	recorded          bool
	calls             int
	sample            []byte
	sampleUnavailable bool
	sampleCalls       int
}

func (c *bindingWatchReceiptClient) RecordRoleBindingObservation(_ context.Context, request *v1.RecordRoleBindingObservationRequest, _ ...grpc.CallOption) (*v1.RecordRoleBindingObservationResponse, error) {
	c.sampleCalls++
	if c.sample == nil {
		c.sample = append([]byte(nil), request.SignedObservation...)
	}
	if !bytes.Equal(c.sample, request.SignedObservation) {
		return nil, status.Error(codes.FailedPrecondition, "observation retry changed original bytes/time")
	}
	if c.sampleUnavailable {
		return nil, status.Error(codes.Unavailable, "observation response unknown")
	}
	return &v1.RecordRoleBindingObservationResponse{}, nil
}

func (c *bindingWatchReceiptClient) ClaimRoleBindingObservation(context.Context, *v1.ClaimRoleBindingObservationRequest, ...grpc.CallOption) (*v1.ClaimRoleBindingObservationResponse, error) {
	return nil, status.Error(codes.Unimplemented, "native observation is outside this receipt replay fixture")
}

func (c *bindingWatchReceiptClient) CurrentRoleBinding(context.Context, *v1.CurrentRoleBindingRequest, ...grpc.CallOption) (*v1.CurrentRoleBindingResponse, error) {
	raw, _ := json.Marshal(c.permit)
	return &v1.CurrentRoleBindingResponse{Permit: raw, Recorded: c.recorded}, nil
}

func (c *bindingWatchReceiptClient) RecordRoleBindingReceipt(_ context.Context, request *v1.RecordRoleBindingReceiptRequest, _ ...grpc.CallOption) (*v1.RecordRoleBindingReceiptResponse, error) {
	c.calls++
	if c.unavailable {
		return nil, status.Error(codes.Unavailable, "receipt outcome unknown")
	}
	if !bytes.Equal(request.SignedReceipt, c.receipt) {
		return nil, status.Error(codes.FailedPrecondition, "not the original durable receipt")
	}
	c.recorded = true
	return &v1.RecordRoleBindingReceiptResponse{}, nil
}

func TestBindingWatchReplaysDurableReceiptWithoutExecution(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := domain.RoleBindingSubject{TenantID: "tenant", NodeID: "node", IngressPointID: "access", SubjectID: "role"}
	resource := domain.RoleBindingResourceID(subject)
	signer := domain.NodeRecoverySigner{Scope: domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: "native-namespace"}, PublicKey: base64.RawURLEncoding.EncodeToString(pub)}
	// The expired permit is historical evidence, never an execution grant.
	p := domain.RoleBindingPlanPermit{SchemaVersion: domain.RoleBindingPermitVersion, TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: signer.Scope.NamespaceID, ResourceID: resource,
		WorkID: "work-" + strings.Repeat("a", 64), TargetRevision: 1, InputGeneration: 1, PlanHash: strings.Repeat("b", 64), ArtifactDigest: strings.Repeat("c", 64), AuthorityEpoch: "epoch", AuthorityGeneration: 1, NodeFence: 1,
		OperationID: "operation", ExpiresAt: time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Format(time.RFC3339)}
	r, err := domain.SignRoleBindingInstallation(domain.RoleBindingInstallation{SchemaVersion: domain.RoleBindingInstallationVersion, AuthorityID: "authority", Permit: p, ObservedDigest: strings.Repeat("d", 64)}, key)
	if err != nil {
		t.Fatal(err)
	}
	// This is the canonical private journal format produced by the native
	// installer. No authority client or executable nft path is supplied: an
	// attempted native installation during replay would fail this test.
	record := struct {
		SchemaVersion string                                `json:"schemaVersion"`
		Permit        domain.RoleBindingPlanPermit          `json:"permit"`
		BaseDigest    string                                `json:"baseDigest"`
		Receipt       *domain.SignedRoleBindingInstallation `json:"receipt,omitempty"`
	}{"switchyard.node-role-binding-journal.v1", p, strings.Repeat("e", 64), &r}
	raw, _ := json.Marshal(record)
	sum := sha256.Sum256([]byte(resource))
	name := filepath.Join(directory, "role-binding-"+hex.EncodeToString(sum[:])+".json")
	if err := os.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
	signed, _ := json.Marshal(r)
	client := &bindingWatchReceiptClient{permit: p, receipt: signed, unavailable: true}
	var output bytes.Buffer
	w := nodeBindingWatch{config: nodeBindingWatchConfig{ResourceID: resource, JournalDir: directory, Authority: blockAuthorityConfig{Recovery: serveRecovery{AuthorityID: "authority", Epoch: p.AuthorityEpoch}}}, receiver: client, signer: signer, output: json.NewEncoder(&output)}
	if err := w.step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.acknowledged != nil || client.recorded || !bytes.Contains(output.Bytes(), []byte("receipt-unconfirmed")) {
		t.Fatal("unknown response was treated as durable acknowledgement")
	}
	client.unavailable = false
	if err := w.step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.acknowledged == nil || *w.acknowledged != r || !client.recorded {
		t.Fatal("the persisted exact receipt did not recover after an unknown response")
	}
	// Simulate a new watch process: it again sends the same expired receipt,
	// with no native mutation or creation of a replacement operation.
	w.acknowledged = nil
	beforeCalls := client.calls
	if err := w.step(t.Context()); err != nil || client.calls != beforeCalls+1 {
		t.Fatalf("restart did not replay original signing history: %v", err)
	}
	after, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("receipt replay rewrote local native history")
	}
	// A historical recorded flag is insufficient when the server rejects
	// this exact signed readback, even if its permit identity is unchanged.
	w.acknowledged = nil
	client.receipt = []byte("another-signed-readback-for-the-same-permit")
	output.Reset()
	if err := w.step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.acknowledged != nil || !bytes.Contains(output.Bytes(), []byte("receipt-rejected")) || bytes.Contains(output.Bytes(), []byte("receipt-confirmed")) {
		t.Fatal("recorded flag hid rejection of the exact local receipt")
	}
	sample, err := domain.SignRoleBindingObservation(domain.RoleBindingObservation{SchemaVersion: domain.RoleBindingObservationVersion, Installation: r, State: domain.RoleBindingNativeMatched, NativeDigest: r.Installation.ObservedDigest, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}, key)
	if err != nil {
		t.Fatal(err)
	}
	w.observation = &sample
	client.sampleUnavailable = true
	if err := w.observe(t.Context(), r); err != nil || w.observation == nil {
		t.Fatalf("unknown native observation response lost the original sample: %v", err)
	}
	client.sampleUnavailable = false
	if err := w.observe(t.Context(), r); err != nil || w.observation != nil || w.observedInstallation == nil || *w.observedInstallation != r {
		t.Fatalf("native observation retry did not confirm its original bytes: %v", err)
	}
	calls := client.sampleCalls
	if err := w.observe(t.Context(), r); err != nil || client.sampleCalls != calls {
		t.Fatalf("unchanged confirmed sample was needlessly regenerated: %v", err)
	}
}
