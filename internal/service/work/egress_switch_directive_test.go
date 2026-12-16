package work

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type egressSwitchDirectiveStub struct {
	claim  domain.SignedEgressSwitchGroupDirective
	found  bool
	report func(domain.SignedEgressSwitchGroupDirective, []byte) error
}

func (s *egressSwitchDirectiveStub) ClaimEgressSwitchDirective(context.Context, domain.NodeRecoveryScope, string) (domain.SignedEgressSwitchGroupDirective, bool, error) {
	return s.claim, s.found, nil
}

func (s *egressSwitchDirectiveStub) RecordEgressSwitchDirective(_ context.Context, _ domain.NodeRecoveryScope,
	signed domain.SignedEgressSwitchGroupDirective, receipt []byte,
) error {
	if s.report != nil {
		return s.report(signed, receipt)
	}
	return nil
}

func egressDirectiveService(t *testing.T, authority EgressSwitchDirectiveAuthority) (*RoutedReceiptService, domain.NodeRecoveryScope) {
	t.Helper()
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	service := &RoutedReceiptService{
		enrolledStage: func(context.Context) (domain.NodeRecoveryScope, RoutedReceiptWriter, error) {
			return scope, nil, nil
		},
		switchDirectives: authority,
	}
	return service, scope
}

func signedDirectiveAsk(t *testing.T, scope domain.NodeRecoveryScope) domain.SignedEgressSwitchGroupDirective {
	t.Helper()
	now := time.Now().UTC()
	key := make([]byte, 64)
	signed, err := domain.SignEgressSwitchGroupDirective(domain.EgressSwitchGroupDirective{
		SchemaVersion: domain.EgressSwitchDirectiveVersion, TenantID: scope.TenantID, NodeID: scope.NodeID,
		NamespaceID: scope.NamespaceID, PlanHash: strings.Repeat("a", 64), GroupID: "0123456789abcdef",
		Directive: domain.DefaultEgressSwitchDirective(), OperationID: "op-1", Version: 1,
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}, key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestEgressSwitchDirectiveRequiresConfiguredAuthority(t *testing.T) {
	service, _ := egressDirectiveService(t, nil)
	if _, err := service.ClaimEgressSwitchDirective(t.Context(),
		&v1.ClaimEgressSwitchDirectiveRequest{PlanHash: strings.Repeat("a", 64)}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("an unconfigured authority was used: %v", err)
	}
}

func TestEgressSwitchDirectiveClaimBindsThePlan(t *testing.T) {
	signed := signedDirectiveAsk(t, domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"})
	service, _ := egressDirectiveService(t, &egressSwitchDirectiveStub{claim: signed, found: true})
	if _, err := service.ClaimEgressSwitchDirective(t.Context(),
		&v1.ClaimEgressSwitchDirectiveRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a claim without a plan was accepted: %v", err)
	}
	reply, err := service.ClaimEgressSwitchDirective(t.Context(),
		&v1.ClaimEgressSwitchDirectiveRequest{PlanHash: strings.Repeat("a", 64)})
	if err != nil || len(reply.GetDirective()) == 0 {
		t.Fatalf("a pending directive was not returned: %v", err)
	}
	var decoded domain.SignedEgressSwitchGroupDirective
	if err := json.Unmarshal(reply.GetDirective(), &decoded); err != nil || decoded.Directive.GroupID != "0123456789abcdef" {
		t.Fatalf("the returned directive was not canonical: %v", err)
	}
	// No pending directive is an empty reply, not an error.
	empty, _ := egressDirectiveService(t, &egressSwitchDirectiveStub{})
	if reply, err := empty.ClaimEgressSwitchDirective(t.Context(),
		&v1.ClaimEgressSwitchDirectiveRequest{PlanHash: strings.Repeat("a", 64)}); err != nil || len(reply.GetDirective()) != 0 {
		t.Fatalf("an empty claim was not empty: %+v %v", reply, err)
	}
}

func TestEgressSwitchDirectiveReportRequiresScopeAndReceipt(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	signed := signedDirectiveAsk(t, scope)
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	reported := false
	service, _ := egressDirectiveService(t, &egressSwitchDirectiveStub{report: func(domain.SignedEgressSwitchGroupDirective, []byte) error {
		reported = true
		return nil
	}})
	if _, err := service.ReportEgressSwitchDirective(t.Context(),
		&v1.ReportEgressSwitchDirectiveRequest{Directive: raw}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a receipt without an applied proof was accepted: %v", err)
	}
	other := signedDirectiveAsk(t, domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "other", NamespaceID: "root"})
	otherRaw, _ := json.Marshal(other)
	if _, err := service.ReportEgressSwitchDirective(t.Context(), &v1.ReportEgressSwitchDirectiveRequest{
		Directive: otherRaw, Receipt: []byte("receipt")}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("another node's directive was accepted: %v", err)
	}
	proof, err := domain.SignEgressSwitchDirectiveReceipt(domain.EgressSwitchDirectiveReceipt{
		OperationID: signed.Directive.OperationID, GroupID: signed.Directive.GroupID, Version: signed.Directive.Version,
		PlanHash: signed.Directive.PlanHash, Result: domain.EgressSwitchDirectiveApplied, ReceivedAt: time.Now().UTC(),
	}, ed25519KeyForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := service.ReportEgressSwitchDirective(t.Context(), &v1.ReportEgressSwitchDirectiveRequest{
		Directive: raw, Receipt: receipt})
	if err != nil || reply == nil || !reported {
		t.Fatalf("a valid receipt was refused: %+v %v", reply, err)
	}
}

// The receipt service must answer an expired record with success: the node is
// not at fault, so retrying or dead-lettering it would poison the queue.
type expiredObservationWriter struct {
	RoutedReceiptWriter
}

func (expiredObservationWriter) RecordEgressSwitchObservation(context.Context, domain.SignedEgressSwitchObservation) error {
	return expiredStubError{}
}

type expiredStubError struct{}

func (expiredStubError) Error() string { return "expired" }

func (expiredStubError) ExpiredEgressSwitchRecord() bool { return true }

// A storage failure is retryable: the service answers Unavailable so the node
// keeps the record at the head of its queue instead of dropping it.
func TestEgressSwitchRecordFailureClassification(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	observation, err := domain.SignEgressSwitchObservation(domain.EgressSwitchObservation{
		SchemaVersion: domain.EgressSwitchObservationVersion, TenantID: scope.TenantID, NodeID: scope.NodeID,
		NamespaceID: scope.NamespaceID, PlanHash: strings.Repeat("a", 64), GroupID: "0123456789abcdef", Sequence: 2,
		ObservedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		FromPosition: 0, ToPosition: 1, FromEgressID: "primary", ToEgressID: "backup",
		Reason: "candidate-down", Mode: domain.EgressSwitchAuto,
		Evidence: domain.EgressSwitchEvidence{FromPhase: domain.EgressHealthDown, FromObservedAt: time.Now().UTC(),
			ToPhase: domain.EgressHealthHealthy, ToObservedAt: time.Now().UTC()}}, ed25519KeyForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	service := &RoutedReceiptService{auth: staticAuthenticator{},
		writer:     expiredObservationWriter{},
		principals: map[string]domain.NodeRecoveryScope{"mtls:v1:" + staticCertificate: scope}}
	// An expired record is acknowledged, not reported as a failure.
	if _, err := service.RecordEgressSwitch(t.Context(),
		&v1.RecordEgressSwitchRequest{SignedObservation: raw}); err != nil {
		t.Fatalf("an expired record was reported as a failure: %v", err)
	}
	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
	}{
		{"storage failure", errors.New("etcd unavailable"), codes.Unavailable},
		{"combined validation and storage failure", errors.Join(domain.ErrEgressSwitch, errors.New("etcd unavailable")), codes.Unavailable},
		{"domain validation", domain.ErrEgressSwitch, codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failing := &RoutedReceiptService{auth: staticAuthenticator{},
				writer:     failingObservationWriter{err: tc.err},
				principals: map[string]domain.NodeRecoveryScope{"mtls:v1:" + staticCertificate: scope}}
			if _, err := failing.RecordEgressSwitch(t.Context(),
				&v1.RecordEgressSwitchRequest{SignedObservation: raw}); status.Code(err) != tc.code {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}
}

type failingObservationWriter struct {
	RoutedReceiptWriter
	err error
}

func (w failingObservationWriter) RecordEgressSwitchObservation(context.Context, domain.SignedEgressSwitchObservation) error {
	return w.err
}

const staticCertificate = "b185e71ff67f3f35661fea57967bca11225b3e6268288fccae0cf5d23aecf8c8"

type staticAuthenticator struct{}

func (staticAuthenticator) Authenticate(context.Context) (inventory.Principal, error) {
	return inventory.Principal{ID: "mtls:v1:" + staticCertificate}, nil
}

func ed25519KeyForTest(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
