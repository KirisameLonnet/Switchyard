package main

import (
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestTopologyPathRebindDiagnosticsUsePublicPlanEnvelope(t *testing.T) {
	token := "meshReplacement." + strings.Repeat("a", 64)
	for _, code := range []string{compiler.MeshRebindRequired, compiler.MeshRetiredRole, compiler.MeshRetirementUnverified} {
		err := controller.RejectCompilation(compiler.CompileDiagnostic{Code: code, Field: token})
		result := kerrors.FromError(topologyPathError(err))
		if result.Code != 412 || result.Reason != "PLAN_REJECTED" ||
			result.Metadata["compileCode"] != code || result.Metadata["compileField"] != token {
			t.Fatalf("browser cannot read rebind diagnostic: %+v", result)
		}
	}
}

func TestTopologyPathQueryAcceptsSelectorsWithoutHandwrittenCandidates(t *testing.T) {
	values := url.Values{
		"tenantId": {"tenant"}, "subjectId": {"device"}, "egressId": {domain.RegisteredEgressID("tenant", "actor", "add-exit")},
		"source": {"192.0.2.42"}, "destination": {"203.0.113.80"}, "protocol": {"6"},
		"destinationPort": {"443"}, "packetLength": {"1000"},
	}
	read := func(params url.Values) error {
		_, _, err := readTopologyPathQuery(httptest.NewRequest("GET", "/v1/topology-path?"+params.Encode(), nil))
		return err
	}
	if err := read(values); err != nil {
		t.Fatal(err)
	}
	values.Set("nextHop", "untrusted-node")
	if err := read(values); err == nil {
		t.Fatal("the browser could supply an untrusted route candidate")
	}
	delete(values, "nextHop")
	values.Add("destination", "203.0.113.90")
	if err := read(values); err == nil {
		t.Fatal("an ambiguous destination was accepted")
	}
}

type topologyDeadlineRecorder struct{ *httptest.ResponseRecorder }

func (topologyDeadlineRecorder) SetReadDeadline(time.Time) error { return nil }

func TestTopologyPreparationRequiresCanonicalRevisionAndExactSelectors(t *testing.T) {
	egress := domain.RegisteredEgressID("tenant", "actor", "add-exit")
	read := func(revision, extra string) error {
		body := fmt.Sprintf(`{"resourceId":"policy","expectedRevision":%s,"path":{"tenantId":"tenant","subjectId":"device","egressId":%q,
			"source":"192.0.2.42","destination":"203.0.113.80","protocol":6,"destinationPort":443,"packetLength":1280%s}}`, revision, egress, extra)
		request := httptest.NewRequest("POST", topologyPathPrepare, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		_, _, err := readTopologyPreparationBody(topologyDeadlineRecorder{httptest.NewRecorder()}, request)
		return err
	}
	if err := read(`"18446744073709551614"`, ""); err != nil {
		t.Fatal("an exact high revision was rejected", err)
	}
	if err := read(`18446744073709551614`, ""); err == nil {
		t.Fatal("accepted an outstanding revision that cannot safely pass through browser JSON numbers")
	}
	if err := read(`"14"`, `,"nextHop":"supplied-by-browser"`); err == nil {
		t.Fatal("the browser was allowed to supply native route data")
	}
}
