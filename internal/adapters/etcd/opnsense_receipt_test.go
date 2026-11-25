package etcd

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"go.etcd.io/etcd/api/v3/mvccpb"

	"switchyard/internal/domain"
)

func TestOPNsenseReceiptDecodesCanonicalEmbeddedScope(t *testing.T) {
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "router"}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	head := WriterHead{AuthorityID: "recovery", Epoch: "epoch", Generation: 1, RoutedSigners: []domain.NodeRecoverySigner{
		{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))},
	}}
	digest := strings.Repeat("a", 64)
	receipt, err := domain.SignOPNsenseInstallation(domain.OPNsenseInstallation{
		SchemaVersion: domain.OPNsenseReceiptVersion, AuthorityID: head.AuthorityID, RulesDigest: digest, ManagementDigest: digest,
		Permit: domain.OPNsensePlanPermit{NodeRecoveryScope: scope, OperationID: "apply", AuthorityEpoch: head.Epoch,
			AuthorityGeneration: 1, NodeFence: 1, ReleaseResourceID: "policy", ReleaseWorkID: "work-" + digest, TargetRevision: 1,
			InputGeneration: 1, PlanHash: digest, ArtifactDigest: digest, ExpiresAt: "2026-11-25T12:00:00Z",
			Leases: []domain.OPNsenseRuleLease{{UUID: "290573a1-bc47-489b-9c45-13f18393b687", Lease: "pf-lease"}}},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	row := mvccpb.KeyValue{CreateRevision: 4, ModRevision: 4, Value: raw}
	if proof, valid := decodeOPNsenseReceipt(&row, head, scope); !valid || proof.Installation.Permit.NodeRecoveryScope != scope {
		t.Fatal("a valid signed receipt with flattened permit scope could not be read")
	}
	row.Value = []byte(strings.Replace(string(raw), `"tenantId":"tenant"`, `"tenantId":"tenant","tenantId":"tenant"`, 1))
	if _, valid := decodeOPNsenseReceipt(&row, head, scope); valid {
		t.Fatal("a duplicate permit field was accepted")
	}
}
