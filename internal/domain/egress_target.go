package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

const EgressTargetIntentVersion = "switchyard.egress-target.v1"

var ErrEgressTarget = errors.New("invalid egress target configuration")

type EgressTargetReference struct {
	TenantID string `json:"tenantId"`
	EgressID string `json:"egressId"`
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
}

func (r EgressTargetReference) Valid() bool {
	return (EgressTargetScope{r.TenantID, r.EgressID}).Valid() && r.Revision > 0 && inventoryDigest(r.Digest)
}

type EgressTargetScope struct{ TenantID, EgressID string }

func (s EgressTargetScope) Valid() bool { return inventoryID(s.TenantID) && inventoryID(s.EgressID) }

// A stable target selects existing, frozen candidates. It neither creates an
// interface nor grants routing permission. Alias never replaces a native name.
type EgressTargetIntent struct {
	SchemaVersion        string                      `json:"schemaVersion"`
	TenantID             string                      `json:"tenantId"`
	EgressID             string                      `json:"egressId"`
	Alias                string                      `json:"alias,omitempty"`
	Input                EgressInputReference        `json:"input"`
	Interface            InventoryInterfaceReference `json:"interface"`
	ConfirmationRevision uint64                      `json:"confirmationRevision"`
	Targets              []EgressCandidateReference  `json:"targets"`
}

// Node/namespace/tenant are inherited from the confirmed interface. PF's
// subject and lease remain explicit, rather than becoming a global candidate.
type EgressCandidateReference struct {
	CandidateID string `json:"candidateId"`
	LeaseID     string `json:"leaseId"`
	Family      string `json:"family"`
	SubjectID   string `json:"subjectId,omitempty"`
}

type EgressInputReference struct {
	ResourceID string `json:"resourceId"`
	Generation uint64 `json:"generation"`
	Digest     string `json:"digest"`
}

func (r EgressInputReference) Valid() bool {
	return inventoryID(r.ResourceID) && !IsRoleBindingResourceID(r.ResourceID) && !IsObjectLibraryResourceID(r.ResourceID) && !IsEgressTargetResourceID(r.ResourceID) && r.Generation > 0 && inventoryDigest(r.Digest)
}

func (r EgressCandidateReference) Valid() bool {
	return inventoryID(r.CandidateID) && inventoryID(r.LeaseID) && (r.Family == "ipv4" || r.Family == "ipv6") && (r.SubjectID == "" || inventoryID(r.SubjectID))
}

func EgressTargetResourceID(tenant, egress string) string {
	raw, _ := json.Marshal([2]string{tenant, egress})
	sum := sha256.Sum256(raw)
	return "egress-target-" + hex.EncodeToString(sum[:])
}
func IsEgressTargetResourceID(resource string) bool {
	return strings.HasPrefix(resource, "egress-target-") && inventoryDigest(strings.TrimPrefix(resource, "egress-target-"))
}

func (e EgressTargetIntent) Canonical() (EgressTargetIntent, error) {
	var empty EgressTargetIntent
	if e.SchemaVersion != EgressTargetIntentVersion || !(EgressTargetScope{e.TenantID, e.EgressID}).Valid() || e.Alias != "" && !inventoryID(e.Alias) || !e.Input.Valid() || !e.Interface.Valid() || e.Interface.Scope.TenantID != e.TenantID || e.ConfirmationRevision == 0 || len(e.Targets) == 0 || len(e.Targets) > 2 {
		return empty, ErrEgressTarget
	}
	e.Targets = slices.Clone(e.Targets)
	seen := map[string]bool{}
	for _, target := range e.Targets {
		if !target.Valid() || seen[target.Family] || target.SubjectID != e.Targets[0].SubjectID {
			return empty, ErrEgressTarget
		}
		seen[target.Family] = true
	}
	slices.SortFunc(e.Targets, func(a, b EgressCandidateReference) int { return strings.Compare(a.Family, b.Family) })
	return e, nil
}

// These are frozen identity facts obtained by the authority. A pure compiler
// cannot establish signature provenance or freshness; publishing must pin the
// real observation, boot watermark and confirmation in its final transaction.
type EgressInterfaceFacts struct {
	Reference             InventoryInterfaceReference `json:"reference"`
	ConfirmationRevision  uint64                      `json:"confirmationRevision"`
	NativeName            string                      `json:"nativeName"`
	NativeConfigurationID string                      `json:"nativeConfigurationId,omitempty"`
	AddressFamilies       []string                    `json:"addressFamilies"`
	Link                  InventoryLink               `json:"link"`
}

func (f EgressInterfaceFacts) Canonical() (EgressInterfaceFacts, error) {
	var empty EgressInterfaceFacts
	if !f.Reference.Valid() || f.ConfirmationRevision == 0 || !inventoryID(f.NativeName) || f.NativeConfigurationID != "" && !inventoryID(f.NativeConfigurationID) || len(f.AddressFamilies) == 0 || len(f.AddressFamilies) > 2 ||
		(f.Link != InventoryLinkUp && f.Link != InventoryLinkDown && f.Link != InventoryLinkUnknown) {
		return empty, ErrEgressTarget
	}
	f.AddressFamilies = slices.Clone(f.AddressFamilies)
	slices.Sort(f.AddressFamilies)
	for i, family := range f.AddressFamilies {
		if family != "ipv4" && family != "ipv6" || i > 0 && f.AddressFamilies[i-1] == family {
			return empty, ErrEgressTarget
		}
	}
	return f, nil
}

// Only the selected projection is published. A target does not disclose
// unrelated roles or paths from its source resource's compilation inputs.
type ResolvedEgressEndpoint struct {
	Reference             EgressCandidateReference `json:"reference"`
	Platform              string                   `json:"platform"`
	NativeInterface       string                   `json:"nativeInterface"`
	NativeConfigurationID string                   `json:"nativeConfigurationId,omitempty"`
	Gateway               string                   `json:"gateway,omitempty"`
	FrozenAvailability    string                   `json:"frozenAvailability"`
}

type ResolvedEgressTarget struct {
	Intent    EgressTargetIntent       `json:"intent"`
	Interface EgressInterfaceFacts     `json:"interface"`
	Endpoints []ResolvedEgressEndpoint `json:"endpoints"`
}
