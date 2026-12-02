package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
)

const NativeClientCensusVersion = "switchyard.native-clients.v1"
const AuthOperationInventoryRegisterClient = "inventory.register-client"
const AuthOperationNodeEnrollment = "nodes.enroll"

type RegisterInventoryClient struct {
	Scope       InventoryObservationScope
	Discovery   InventoryClientRegistration
	Alias       string
	OperationID string
}

func (r RegisterInventoryClient) Valid() bool {
	return r.Scope.Valid() && r.Discovery.Valid() &&
		r.Scope.NamespaceID == r.Discovery.NamespaceID && inventoryID(r.Alias) && inventoryID(r.OperationID)
}

// InventoryClientRegistration binds an explicit role registration to one
// observed candidate. It never grants permission or installs a policy.
type InventoryClientRegistration struct {
	NamespaceID       string          `json:"namespaceId"`
	Source            InventorySource `json:"source"`
	CandidateID       string          `json:"candidateId"`
	ObservationDigest string          `json:"observationSha256"`
}

func (r InventoryClientRegistration) Valid() bool {
	return inventoryID(r.NamespaceID) && r.Source.Valid() && proofDigest(r.CandidateID) && proofDigest(r.ObservationDigest)
}

// InventoryClient is local observation evidence. CandidateID is a scoped
// fingerprint, never a role ID, authentication result or management grant.
type InventoryClient struct {
	CandidateID string            `json:"candidateId"`
	InterfaceID string            `json:"interfaceId"`
	Kind        string            `json:"kind"`
	LocalKey    string            `json:"localKey"`
	NativeName  string            `json:"nativeName"`
	Addresses   []string          `json:"addresses"`
	Sources     []string          `json:"sources"`
	Visibility  SubjectVisibility `json:"visibility"`
	State       string            `json:"state"`
}

type InventoryClientCensus struct {
	SchemaVersion string            `json:"schemaVersion"`
	Complete      bool              `json:"complete"`
	Interfaces    []string          `json:"interfaces"`
	Coverage      []string          `json:"coverage"`
	Clients       []InventoryClient `json:"clients"`
}

func InventoryClientFingerprint(scope InventoryObservationScope, source InventorySource, client InventoryClient) string {
	raw, _ := json.Marshal(struct {
		Scope                InventoryObservationScope
		Source               InventorySource
		Interface, Kind, Key string
	}{scope, source, client.InterfaceID, client.Kind, client.LocalKey})
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func (c *InventoryClientCensus) valid(interfaces []InventoryInterface) bool {
	if c == nil {
		return true
	}
	if c.SchemaVersion != NativeClientCensusVersion || !c.Complete || len(c.Interfaces) == 0 || len(c.Interfaces) > 128 || len(c.Clients) > 4096 || c.Clients == nil || len(c.Coverage) == 0 {
		return false
	}
	available := map[string]bool{}
	for _, row := range interfaces {
		available[row.InterfaceID] = true
	}
	selected := map[string]bool{}
	for i, id := range c.Interfaces {
		if !available[id] || i > 0 && c.Interfaces[i-1] >= id {
			return false
		}
		selected[id] = true
	}
	for i, source := range c.Coverage {
		if !slices.Contains([]string{"dhcp-v4", "neighbor-v4", "neighbor-v6", "wireguard-allowed-ips"}, source) || i > 0 && c.Coverage[i-1] >= source {
			return false
		}
	}
	for i, row := range c.Clients {
		if !selected[row.InterfaceID] || !inventoryID(row.LocalKey) || !inventoryText(row.NativeName) || len(row.Addresses) == 0 || len(row.Addresses) > 256 || len(row.Sources) == 0 || len(row.CandidateID) != 64 || i > 0 && c.Clients[i-1].CandidateID >= row.CandidateID {
			return false
		}
		if raw, err := hex.DecodeString(row.CandidateID); err != nil || len(raw) != sha256.Size {
			return false
		}
		if row.Kind != "lan" && row.Kind != "wireguard" || !slices.Contains([]SubjectVisibility{SubjectIndividual, SubjectAggregate, SubjectVisibilityUnknown}, row.Visibility) || !slices.Contains([]string{"observed", "configured", "recent-handshake", "conflict"}, row.State) {
			return false
		}
		for j, address := range row.Addresses {
			p, e := netip.ParsePrefix(address)
			if e != nil || p != p.Masked() || p.String() != address || j > 0 && row.Addresses[j-1] >= address {
				return false
			}
		}
		for j, source := range row.Sources {
			if !slices.Contains([]string{"dhcp-v4", "neighbor-v4", "neighbor-v6", "wireguard-allowed-ips", "wireguard-handshake"}, source) || j > 0 && row.Sources[j-1] >= source {
				return false
			}
		}
	}
	return true
}
