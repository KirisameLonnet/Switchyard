package etcd

import (
	"encoding/json"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestInventoryConfirmationJSONKeepsExactEmbeddedScope(t *testing.T) {
	request := domain.InventoryConfirmationRequest{Reference: domain.InventoryInterfaceReference{Scope: domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}, IngressPointID: "point"}, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "native-domain"}, InterfaceID: "interface"}, OperationID: "confirm", ObservationSHA256: strings.Repeat("a", 64)}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var decoded domain.InventoryConfirmationRequest
	if err := decode(raw, &decoded); err != nil || decoded != request {
		t.Fatalf("embedded scope shape: %+v %v", decoded, err)
	}
	for _, bad := range []string{
		strings.Replace(string(raw), `"tenantId":"tenant"`, `"tenantId":"tenant","tenantId":"other"`, 1),
		strings.Replace(string(raw), `"tenantId"`, `"tenantid"`, 1),
		strings.Replace(string(raw), `"namespaceId":"root",`, "", 1),
		strings.Replace(string(raw), `"tenantId":"tenant"`, `"tenantId":null`, 1),
		strings.Replace(string(raw), `"operationId":"confirm"`, `"operationId":"confirm","actorId":"forged"`, 1),
	} {
		if err := decode([]byte(bad), &decoded); err == nil {
			t.Fatalf("ambiguous confirmation JSON accepted: %s", bad)
		}
	}
}
