package compiler

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestIntentServiceGroupMatchesTheNamedProtocolsAndPorts(t *testing.T) {
	source := netip.MustParseAddr("192.0.2.1")
	destination := netip.MustParseAddr("198.51.100.1")
	reference := fmt.Sprintf(`"serviceGroup":{"tenantId":"tenant","libraryId":"objects","revision":"9007199254740993","sha256":"%s","definition":{"id":"https","name":"Web access","protocols":[17,6],"destinationPorts":[{"first":444,"last":444},{"first":443,"last":443}]}}`, strings.Repeat("a", 64))
	makeSnapshot := func(condition string) domain.Snapshot {
		raw := fmt.Appendf(nil, `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[{"id":"service","order":4,"match":{%s},"action":{"kind":"block"}}],"addressGroups":[]}`, condition)
		return domain.Snapshot{Kind: domain.SnapshotIntent, Version: "v1", Digest: objectLibraryDigest(raw), Content: raw}
	}
	analysis, err := AnalyzeIntentSnapshot("tenant", makeSnapshot(reference))
	if err != nil || len(analysis.ServiceGroups) != 1 || analysis.ServiceGroups[0].Revision != 9007199254740993 {
		t.Fatalf("exact service reference lost: %+v %v", analysis.ServiceGroups, err)
	}
	for _, tc := range []struct {
		protocol uint8
		port     *uint16
		rule     string
	}{
		{6, new(uint16(443)), "service"},
		{17, new(uint16(444)), "service"},
		{6, new(uint16(22)), ""},
		{1, nil, ""},
	} {
		decision, err := EvaluatePolicy(analysis.Resolved.Policy, domain.Flow{
			Source: source, Destination: destination, Protocol: &tc.protocol, DestinationPort: tc.port,
		}, nil)
		if err != nil || decision.RuleID != tc.rule {
			t.Fatalf("protocol %d, port %v matched %q, want %q (%v)", tc.protocol, tc.port, decision.RuleID, tc.rule, err)
		}
	}
	for _, bad := range []string{
		strings.Replace(reference, `[17,6]`, `[1,6]`, 1),
		strings.Replace(reference, `"tenantId":"tenant"`, `"tenantId":"other"`, 1),
		reference + `,"protocols":[6]`,
		reference + `,"negateDestinationPorts":true`,
	} {
		if _, err := AnalyzeIntentSnapshot("tenant", makeSnapshot(bad)); err == nil {
			t.Fatalf("invalid service rule was accepted: %s", bad)
		}
	}
}

func TestEmptyServiceGroupsKeepLegacyObjectLibraryBytes(t *testing.T) {
	const old = `{"schemaVersion":"switchyard.object-library.v1","tenantId":"tenant","libraryId":"objects","addressGroups":[],"ruleSources":[]}`
	library, err := ParseObjectLibraryIntent("tenant", []byte(old))
	if err != nil {
		t.Fatal(err)
	}
	library.ServiceGroups = []domain.LibraryServiceGroup{}
	if got := string(objectLibraryJSON(t, library)); got != old {
		t.Fatalf("legacy byte representation changed: %s", got)
	}
}
