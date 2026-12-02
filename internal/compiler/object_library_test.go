package compiler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func objectLibraryJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func objectLibraryGroup(id string) *string { return &id }

func objectLibraryFixture(t *testing.T) (domain.ObjectLibraryIntent, domain.Snapshot) {
	t.Helper()
	raw := []byte("192.0.2.0/24\n2001:db8:1::/64\n")
	pin, err := NormalizeIPRuleSource("租户-a", domain.IPRuleSourceVersion{SourceID: "vendor-feed", GroupID: "imported", Format: IPRuleSourceFormat,
		UpstreamVersion: "release-7", UpstreamDigest: objectLibraryDigest(raw), ImportedAt: "2026-12-01T00:00:00Z"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	sourceRaw := objectLibraryJSON(t, domain.IPRuleSourceSnapshot{SchemaVersion: IPRuleSourcesCompileSchema, TenantID: "租户-a", Sources: []domain.IPRuleSourceVersion{pin}})
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	library := domain.ObjectLibraryIntent{SchemaVersion: domain.ObjectLibraryIntentVersion, TenantID: "租户-a", LibraryID: "对象集/α",
		AddressGroups: []domain.LibraryAddressGroup{
			{ID: "local", Members: []domain.LibraryAddressMember{{ID: "stable-prefix", Prefix: &prefix}}},
			{ID: "bundle", Members: []domain.LibraryAddressMember{{ID: "local-ref", GroupID: objectLibraryGroup("local")}, {ID: "imported-ref", GroupID: objectLibraryGroup("imported")}}}},
		RuleSources: []domain.LibraryRuleSource{{SourceID: pin.SourceID, GroupID: pin.GroupID, UpstreamVersion: pin.UpstreamVersion, UpstreamDigest: pin.UpstreamDigest}}}
	return library, domain.Snapshot{Kind: domain.SnapshotSources, Version: "source-generation-9", Digest: objectLibraryDigest(sourceRaw), Content: sourceRaw}
}

func TestObjectLibraryReleasePinsSourceAndCandidate(t *testing.T) {
	library, source := objectLibraryFixture(t)
	primary := domain.RegisteredEgressID(library.TenantID, "editor", "west")
	backup := domain.RegisteredEgressID(library.TenantID, "editor", "east")
	library.RoleGroups = []domain.LibraryRoleGroup{{ID: "roles", Name: "Signed members", Members: []domain.LibraryRoleMember{
		{NodeID: "edge", IngressPointID: "wg", SubjectID: "local"}, {NodeID: "edge", IngressPointID: "lan", SubjectID: "local"},
	}}}
	library.EgressGroups = []domain.LibraryEgressGroup{{ID: "egresses", Name: "Preferred uplinks", EgressIDs: []string{primary, backup}}}
	candidate := objectLibraryJSON(t, library)
	resource := domain.ObjectLibraryResourceID(library.TenantID, library.LibraryID)
	raw, hash, err := CompileObjectLibraryRelease(library.TenantID, resource, 1, candidate, nil, &source)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyObjectLibraryRelease(raw, library.TenantID, resource, hash)
	if err != nil || verified.Effect != ConfigurationOnlyEffect || !bytes.Equal(verified.CandidateJSON, candidate) {
		t.Fatalf("exact configuration publication: %v", err)
	}
	if !slices.Equal(verified.Resolved.Library.EgressGroups[0].EgressIDs, []string{primary, backup}) ||
		len(verified.Resolved.Library.RoleGroups[0].Members) != 2 {
		t.Fatal("group publication lost egress order or collapsed independent ingress memberships")
	}
	resolved, err := ExpandAddressGroups(library.TenantID, verified.Resolved.Groups, []domain.AddressGroupRef{{TenantID: library.TenantID, GroupID: "bundle"}})
	if err != nil || len(resolved) != 3 || len(resolved[0].Sources[0].Path) != 2 || len(verified.Resolved.Sources) != 1 {
		t.Fatalf("trusted source plus local graph/provenance: %+v %v", resolved, err)
	}
	ref := verified.Reference()
	if !ref.Valid() || ref.Digest != objectLibraryDigest(candidate) || ref.Revision != 1 || !strings.HasSuffix(ObjectLibrarySnapshotVersion(ref), ".1") {
		t.Fatal("immutable consumer reference lost original content or revision")
	}
	if _, err := VerifyObjectLibraryRelease(raw, "other-tenant", resource, hash); err == nil {
		t.Fatal("cross-tenant publication verified")
	}
	if _, err := VerifyObjectLibraryRelease(raw, library.TenantID, domain.ObjectLibraryResourceID(library.TenantID, "another library"), hash); err == nil {
		t.Fatal("cross-library publication verified")
	}
	// Edits after compilation cannot mutate the artifact or canonical model.
	canonical, err := library.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	*library.AddressGroups[0].Members[0].Prefix = netip.MustParsePrefix("198.51.100.0/24")
	clear(source.Content)
	clear(candidate)
	if canonical.AddressGroups[1].Members[0].Prefix.String() != "203.0.113.0/24" {
		t.Fatal("canonical library retained a caller-owned prefix")
	}
	if _, err := VerifyObjectLibraryRelease(raw, library.TenantID, resource, hash); err != nil {
		t.Fatalf("caller mutation changed frozen artifact: %v", err)
	}
}

func TestObjectLibraryRejectsAmbiguousDocumentsAndGraphs(t *testing.T) {
	base := `{"schemaVersion":"switchyard.object-library.v1","tenantId":"a","libraryId":"l","addressGroups":[{"id":"g","members":[{"id":"m","prefix":"192.0.2.0/24"}]}],"ruleSources":[]}`
	cases := map[string]string{
		"duplicate":               strings.Replace(base, `"libraryId":"l"`, `"libraryId":"l","libraryId":"other"`, 1),
		"alias":                   strings.Replace(base, `"libraryId"`, `"LibraryId"`, 1),
		"null":                    strings.Replace(base, `"ruleSources":[]`, `"ruleSources":null`, 1),
		"unknown":                 strings.Replace(base, `"ruleSources":[]`, `"ruleSources":[],"nativePlans":[]`, 1),
		"host bits":               strings.Replace(base, "192.0.2.0/24", "192.0.2.1/24", 1),
		"mapped":                  strings.Replace(base, "192.0.2.0/24", "::ffff:192.0.2.0/120", 1),
		"both":                    strings.Replace(base, `"prefix":"192.0.2.0/24"`, `"prefix":"192.0.2.0/24","groupId":"g"`, 1),
		"empty ref beside prefix": strings.Replace(base, `"prefix":"192.0.2.0/24"`, `"prefix":"192.0.2.0/24","groupId":""`, 1),
		"cycle":                   strings.Replace(base, `"prefix":"192.0.2.0/24"`, `"groupId":"g"`, 1),
		"missing":                 strings.Replace(base, `"prefix":"192.0.2.0/24"`, `"groupId":"absent"`, 1),
		"bad UTF-8":               strings.Replace(base, `"libraryId":"l"`, "\"libraryId\":\"\xff\"", 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseObjectLibraryIntent("a", []byte(raw)); err == nil {
				t.Fatal("ambiguous library was accepted")
			}
		})
	}
}

func TestObjectLibraryRequiresExactFrozenSource(t *testing.T) {
	library, source := objectLibraryFixture(t)
	if _, err := ResolveObjectLibrary(library, nil); err == nil {
		t.Fatal("missing source became an empty successful group")
	}
	wrong := source
	wrong.Digest = strings.Repeat("a", 64)
	if _, err := ResolveObjectLibrary(library, &wrong); err == nil {
		t.Fatal("source content digest was not verified")
	}
	library.RuleSources[0].UpstreamVersion = "new-version-with-same-content"
	if _, err := ResolveObjectLibrary(library, &source); err == nil {
		t.Fatal("same bytes at a different upstream version silently replaced the pin")
	}
	library, source = objectLibraryFixture(t)
	library.TenantID = "different-tenant"
	if _, err := ResolveObjectLibrary(library, &source); err == nil {
		t.Fatal("another tenant's valid source was accepted")
	}
	library, _ = objectLibraryFixture(t)
	library.RuleSources[0].GroupID = "local"
	if _, err := library.Canonical(); err == nil {
		t.Fatal("a source replaced a local group's identity")
	}
}

func TestObjectLibraryBoundsRepeatedExpansion(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	library := domain.ObjectLibraryIntent{SchemaVersion: domain.ObjectLibraryIntentVersion, TenantID: "a", LibraryID: "b", RuleSources: []domain.LibraryRuleSource{},
		AddressGroups: []domain.LibraryAddressGroup{{ID: "g0", Members: []domain.LibraryAddressMember{{ID: "p", Prefix: &prefix}}}}}
	for i := 1; i < 16; i++ {
		child := fmt.Sprintf("g%d", i-1)
		library.AddressGroups = append(library.AddressGroups, domain.LibraryAddressGroup{ID: fmt.Sprintf("g%d", i), Members: []domain.LibraryAddressMember{{ID: "left", GroupID: objectLibraryGroup(child)}, {ID: "right", GroupID: objectLibraryGroup(child)}}})
	}
	if _, err := library.Canonical(); err != nil {
		t.Fatalf("fixture is a valid bounded acyclic graph: %v", err)
	}
	if _, err := ResolveObjectLibrary(library, nil); err == nil {
		t.Fatal("exponential provenance expansion escaped its shared budget")
	}
}

func TestObjectLibraryRevisionAndArtifactIntegrity(t *testing.T) {
	library, source := objectLibraryFixture(t)
	candidate := objectLibraryJSON(t, library)
	resource := domain.ObjectLibraryResourceID(library.TenantID, library.LibraryID)
	baseline := &ObjectLibraryBaseline{Revision: 1, Digest: objectLibraryDigest(candidate), Content: candidate}
	raw, hash, err := CompileObjectLibraryRelease(library.TenantID, resource, 2, candidate, baseline, &source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyObjectLibraryRelease(raw, library.TenantID, resource, hash); err != nil {
		t.Fatal(err)
	}
	baseline.Revision = 2
	if _, _, err := CompileObjectLibraryRelease(library.TenantID, resource, 2, candidate, baseline, &source); err == nil {
		t.Fatal("a different baseline revision was accepted")
	}
	var altered ObjectLibraryCompilation
	if json.Unmarshal(raw, &altered) != nil {
		t.Fatal("valid fixture")
	}
	altered.Resolved.Groups[0].Members[0].Prefix = netip.MustParsePrefix("198.51.100.0/24")
	if _, err := VerifyObjectLibraryRelease(objectLibraryJSON(t, altered), library.TenantID, resource, hash); err == nil {
		t.Fatal("tampered resolved object was accepted under the original plan")
	}
	if _, err := VerifyObjectLibraryRelease(bytes.Replace(raw, []byte(ConfigurationOnlyEffect), []byte("install-native-plan"), 1), library.TenantID, resource, hash); err == nil {
		t.Fatal("configuration-only publication acquired an execution effect")
	}
}
