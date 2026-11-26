//go:build linux

package openwrt

import (
	"errors"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestFW4RegistrationPreservesActiveRuleOrder(t *testing.T) {
	const first = `{"rule":{"family":"inet","table":"fw4","chain":"forward","handle":3,"expr":[{"drop":null}]}}`
	const second = `{"rule":{"family":"inet","table":"fw4","chain":"forward","handle":4,"expr":[{"accept":null}]}}`
	const managedJump = `{"rule":{"family":"inet","table":"fw4","chain":"forward","handle":10,"comment":"switchyard:x:forward","expr":[{"jump":{"target":"swy_x"}}]}}`
	draft := FW4Registration{Request: FW4RegistrationRequest{Lease: domain.OpenWrtForwardLease{LeaseID: "x"}}, Nonce: "record"}
	managedChain := `{"chain":{"family":"inet","table":"fw4","name":"swy_x","handle":9,"comment":"` +
		fw4RegistrationMarker(draft.Request, draft.Nonce) + `"}}`
	model := func(rows ...string) []byte {
		return []byte(`{"nftables":[{"metainfo":{"json_schema_version":1}},{"table":{"family":"inet","name":"fw4","handle":1}},` +
			strings.Join(rows, ",") + `]}`)
	}
	baseline, err := fw4RegistrationActiveDigest(model(first, second), draft, false)
	if err != nil {
		t.Fatal(err)
	}
	newHandle := strings.Replace(first, `"handle":3`, `"handle":44`, 1)
	registered, err := fw4RegistrationActiveDigest(model(managedChain, managedJump, newHandle, second), draft, true)
	if err != nil || baseline != registered {
		t.Fatalf("neutral attachments and allocator handles changed baseline: %v", err)
	}
	reordered, err := fw4RegistrationActiveDigest(model(managedChain, managedJump, second, first), draft, true)
	if err != nil || baseline == reordered {
		t.Fatalf("projection lost native rule precedence: %v", err)
	}
	if _, err := fw4RegistrationActiveDigest(model(managedChain, first, second), draft, false); !errors.Is(err, ErrFW4RegistrationCollision) {
		t.Fatalf("preexisting chain escaped collision detection: %v", err)
	}
	alternate := draft
	alternate.Nonce = "other-record"
	if _, err := fw4RegistrationActiveDigest(model(managedChain, managedJump, first, second), alternate, true); !errors.Is(err, ErrFW4RegistrationCollision) {
		t.Fatalf("different native registration escaped identity check: %v", err)
	}
	alternate = draft
	alternate.Request.Scope.NodeID = "unrelated-node"
	if _, err := fw4RegistrationActiveDigest(model(managedChain, managedJump, first, second), alternate, true); !errors.Is(err, ErrFW4RegistrationCollision) {
		t.Fatalf("different node scope reused the same registration nonce: %v", err)
	}
}
