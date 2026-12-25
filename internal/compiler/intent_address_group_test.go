package compiler

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestIntentAddressGroupLibraryPin(t *testing.T) {
	pin := fmt.Sprintf(`"library":{"tenantId":"tenant","libraryId":"objects","revision":"3","sha256":"%s"},`, strings.Repeat("a", 64))
	encode := func(library, nestedLibrary string) []byte {
		return fmt.Appendf(nil, `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},`+
			`"rules":[{"id":"consoles","order":1,"match":{"sourceGroups":[{"tenantId":"tenant","groupId":"parent"}]},"action":{"kind":"block"}}],`+
			`"addressGroups":[{"tenantId":"tenant","id":"parent",%s"members":[{"id":"a","prefix":"10.0.0.0/8"},{"id":"b","group":{"tenantId":"tenant","groupId":"child"}}]},`+
			`{"tenantId":"tenant","id":"child",%s"members":[{"id":"c","prefix":"192.0.2.1"}]}]}`, library, nestedLibrary)
	}
	analyze := func(raw []byte) (domain.IntentAnalysis, error) {
		return AnalyzeIntentSnapshot("tenant", domain.Snapshot{Kind: domain.SnapshotIntent, Version: "v1", Digest: objectLibraryDigest(raw), Content: raw})
	}
	plain, err := analyze(encode("", ""))
	if err != nil {
		t.Fatal(err)
	}
	linked, err := analyze(encode(pin, ""))
	if err != nil || !reflect.DeepEqual(plain.Resolved, linked.Resolved) {
		t.Fatalf("the reference changed the resolved policy: %v", err)
	}
	var document intentDocument
	if err := json.Unmarshal(encode("", ""), &document); err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(document); strings.Contains(string(raw), `"library"`) {
		t.Fatalf("absent reference was serialized: %s", raw)
	}
	ids, err := IntentObjectLibraryIDs("tenant", encode(pin, ""))
	if err != nil || !slices.Equal(ids, []string{"objects"}) {
		t.Fatalf("library IDs: %v %v", ids, err)
	}
	uses, err := PolicyAddressGroupUses("tenant", encode(pin, ""))
	if err != nil || len(uses) != 1 || uses[0].Library.Revision != 3 || uses[0].Group.ID != "parent" ||
		!slices.Equal(uses[0].UnlinkedNested, []string{"child"}) {
		t.Fatalf("uses: %+v %v", uses, err)
	}
	if uses, err := PolicyAddressGroupUses("tenant", encode("", "")); uses != nil || err != nil {
		t.Fatalf("unlinked intent: %+v %v", uses, err)
	}
	for name, bad := range map[string]string{
		"tenant":        strings.Replace(pin, `"tenantId":"tenant"`, `"tenantId":"other"`, 1),
		"revision":      strings.Replace(pin, `"revision":"3"`, `"revision":"0"`, 1),
		"number":        strings.Replace(pin, `"revision":"3"`, `"revision":3`, 1),
		"digest":        strings.Replace(pin, strings.Repeat("a", 64), "abc", 1),
		"unknown field": strings.Replace(pin, `"revision"`, `"groupId":"x","revision"`, 1),
		"missing field": strings.Replace(pin, `"libraryId":"objects",`, "", 1),
	} {
		if _, err := analyze(encode(bad, "")); err == nil {
			t.Fatalf("%s: invalid reference was accepted", name)
		}
	}
	other := strings.Replace(pin, `"objects"`, `"elsewhere"`, 1)
	if _, err := PolicyAddressGroupUses("tenant", encode(pin, other)); err == nil {
		t.Fatal("nested group from another library was accepted")
	}
	if uses, err := PolicyAddressGroupUses("tenant", encode(pin, pin)); err != nil || len(uses) != 2 || uses[0].UnlinkedNested != nil {
		t.Fatalf("linked nested group: %+v %v", uses, err)
	}
}
