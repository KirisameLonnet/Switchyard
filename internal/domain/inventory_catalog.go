package domain

import "strings"

type InventoryCatalogKind string

const (
	InventoryCatalogNodes               InventoryCatalogKind = "nodes"
	InventoryCatalogInterfaces          InventoryCatalogKind = "interfaces"
	InventoryCatalogSubjects            InventoryCatalogKind = "subjects"
	InventoryCatalogEgresses            InventoryCatalogKind = "egresses"
	InventoryCatalogClients             InventoryCatalogKind = "clients"
	AuthOperationInventoryNodeList                           = "inventory.list-nodes"
	AuthOperationInventoryInterfaceList                      = "inventory.list-interfaces"
	AuthOperationInventorySubjectList                        = "inventory.list-subjects"
	AuthOperationInventoryEgressList                         = "inventory.list-egresses"
	AuthOperationInventoryClientList                         = "inventory.list-clients"
)

type InventoryCatalogQuery struct {
	Kind           InventoryCatalogKind `json:"kind"`
	TenantID       string               `json:"tenantId"`
	NodeID         string               `json:"nodeId,omitempty"`
	NamespaceID    string               `json:"namespaceId,omitempty"`
	IngressPointID string               `json:"ingressPointId,omitempty"`
	ResourceID     string               `json:"resourceId,omitempty"`
	Search         string               `json:"search,omitempty"`
	EgressTemplate bool                 `json:"egressTemplate,omitempty"`
}

func (q InventoryCatalogQuery) Valid() bool {
	if !inventoryID(q.TenantID) || q.EgressTemplate && q.Kind != InventoryCatalogEgresses {
		return false
	}
	if q.Search != "" && (q.Kind != InventoryCatalogSubjects && q.Kind != InventoryCatalogClients ||
		len(q.Search) > 256 || q.Search != strings.TrimSpace(q.Search) || !inventoryText(q.Search)) {
		return false
	}
	switch q.Kind {
	case InventoryCatalogNodes:
		return q.NodeID == "" && q.NamespaceID == "" && q.IngressPointID == "" && q.ResourceID == ""
	case InventoryCatalogInterfaces:
		return inventoryID(q.NodeID) && (q.NamespaceID == "" || inventoryID(q.NamespaceID)) && q.IngressPointID == "" && q.ResourceID == ""
	case InventoryCatalogSubjects:
		return inventoryID(q.NodeID) && (q.IngressPointID == "" || inventoryID(q.IngressPointID)) && q.NamespaceID == "" && q.ResourceID == ""
	case InventoryCatalogClients:
		return inventoryID(q.NodeID) && (q.NamespaceID == "" || inventoryID(q.NamespaceID)) && (q.IngressPointID == "" || inventoryID(q.IngressPointID)) && q.ResourceID == ""
	case InventoryCatalogEgresses:
		return inventoryID(q.ResourceID) && q.NodeID == "" && q.NamespaceID == "" && q.IngressPointID == ""
	}
	return false
}

func (q InventoryCatalogQuery) AuthorizationResource() string {
	switch q.Kind {
	case InventoryCatalogNodes:
		return q.TenantID
	case InventoryCatalogEgresses:
		return q.ResourceID
	default:
		return q.NodeID
	}
}

func (q InventoryCatalogQuery) Operation() string {
	switch q.Kind {
	case InventoryCatalogNodes:
		return AuthOperationInventoryNodeList
	case InventoryCatalogInterfaces:
		return AuthOperationInventoryInterfaceList
	case InventoryCatalogSubjects:
		return AuthOperationInventorySubjectList
	case InventoryCatalogClients:
		return AuthOperationInventoryClientList
	case InventoryCatalogEgresses:
		return AuthOperationInventoryEgressList
	}
	return ""
}

type InventoryCatalogSubject struct {
	TenantID          string
	NodeID            string
	IngressPointID    string
	SubjectID         string
	Alias             *string
	AliasRevision     uint64
	Discovery         *InventoryClientRegistration
	ObservedName      string
	ObservedAddresses []string
}

// Candidates come from a registered frozen capability model. Native interface
// references are not a discovered interface UUID or evidence of live reachability.
type InventoryEgressCandidate struct {
	EgressID                 string
	NodeID                   string
	NamespaceID              string
	SubjectID                string
	Platform                 string
	NativeInterface          string
	NativeConfigurationID    string
	Gateway                  string
	Family                   string
	LeaseID                  string
	Availability             string
	PolicySelectable         bool
	RegisteredEgressID       string
	RegisteredEgressAlias    string
	RegisteredEgressRevision uint64
}

type InventoryCatalogNodeDetails struct {
	Alias           string
	Platform        NodeEnrollmentPlatform
	ConnectionState string
}

type InventoryCatalogView struct {
	Complete            bool
	AuthorityEpoch      string
	AuthorityGeneration uint64
	Nodes               []NodeRecoveryScope
	NodeDetails         map[NodeRecoveryScope]InventoryCatalogNodeDetails
	Observations        []InventoryObservationView
	InterfaceIdentities map[string]InventoryInterfaceIdentityView
	ObservationSigner   *NodeRecoverySigner
	Subjects            []InventoryCatalogSubject
	TransitClients      map[string]bool
	Egresses            []InventoryEgressCandidate
	InputGeneration     uint64
	InputDigest         string
}
