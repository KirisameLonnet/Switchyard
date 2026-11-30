package commitpolicy

import (
	"testing"

	"switchyard/internal/domain"
)

func TestMutationV2SeparatesOperationsAndPreservesLegacy(t *testing.T) {
	if PolicyDigest() != "ae9ef10014556883243eda291a92e38166007d3b88dd210f41f9155a0fc924d7" {
		t.Fatal("stored v1 policy digest changed")
	}
	legacy := Snapshot{Schema: SnapshotSchema, Tenant: "tenant", Version: "v1", Complete: true, Grants: []Grant{{Actor: "committer", Resource: "node", Operation: OperationCommitIntent}}}
	digest, err := SnapshotDigest(legacy)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(t.Context(), legacy, digest)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{Tenant: "tenant", Actor: "committer", Resource: "node", Operation: domain.AuthOperationInventoryConfirm, SnapshotVersion: "v1", SnapshotDigest: digest, PolicyDigest: PolicyDigest()}
	if e.Evaluate(t.Context(), request) != Deny {
		t.Fatal("legacy commit grant authorizes confirmation")
	}
	v2 := legacy
	v2.Schema = MutationSnapshotSchema
	v2.Grants = append(append([]Grant{}, legacy.Grants...), Grant{Actor: "confirmer", Resource: "node", Operation: domain.AuthOperationInventoryConfirm})
	if SchemaForGrants(v2.Grants) != MutationSnapshotSchema || PolicyDigestForSchema(v2.Schema) == PolicyDigest() {
		t.Fatal("v2 is not explicitly versioned")
	}
	digest, err = SnapshotDigest(v2)
	if err != nil {
		t.Fatal(err)
	}
	e, err = New(t.Context(), v2, digest)
	if err != nil {
		t.Fatal(err)
	}
	request.SnapshotDigest = digest
	request.PolicyDigest = e.PolicyDigest()
	for _, test := range []struct {
		actor, resource, operation string
		want                       Decision
	}{{"committer", "node", OperationCommitIntent, Allow}, {"committer", "node", domain.AuthOperationInventoryConfirm, Deny}, {"confirmer", "node", domain.AuthOperationInventoryConfirm, Allow}, {"confirmer", "node", OperationCommitIntent, Deny}, {"confirmer", "other", domain.AuthOperationInventoryConfirm, Deny}, {"confirmer", "node", "unknown", Unknown}} {
		r := request
		r.Actor = test.actor
		r.Resource = test.resource
		r.Operation = test.operation
		if got := e.Evaluate(t.Context(), r); got != test.want {
			t.Fatalf("%+v: %s want %s", test, got, test.want)
		}
	}
	request.Actor = "confirmer"
	request.PolicyDigest = PolicyDigest()
	if e.Evaluate(t.Context(), request) != Unknown {
		t.Fatal("v1 digest accepted for v2 policy")
	}
	v2.Schema = SnapshotSchema
	if _, err := SnapshotDigest(v2); err == nil {
		t.Fatal("v1 silently accepted v2 grants")
	}
}
