package work

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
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
	reply, err := service.ReportEgressSwitchDirective(t.Context(), &v1.ReportEgressSwitchDirectiveRequest{
		Directive: raw, Receipt: []byte("applied")})
	if err != nil || reply == nil || !reported {
		t.Fatalf("a valid receipt was refused: %+v %v", reply, err)
	}
	_ = base64.RawURLEncoding
}
