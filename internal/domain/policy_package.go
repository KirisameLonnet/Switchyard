package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

const MaxPolicyPackageDraftBytes = 512 << 10

var (
	ErrPolicyPackageInvalid     = errors.New("invalid policy package")
	ErrPolicyPackageRevision    = errors.New("saved policy package revision changed")
	ErrPolicyPackageArchived    = errors.New("policy package is archived")
	ErrPolicyPackageInUse       = errors.New("policy package is referenced by a device binding")
	ErrPolicyPackageDeployed    = errors.New("policy package owns a current native deployment")
	ErrPolicyPackageOperation   = errors.New("policy package operation already has a different request")
	ErrPolicyPackageDomainGroup = errors.New("policy package domain group reference is missing or changed")
)

type PolicyPackageCreate struct {
	TenantID         string `json:"tenantId"`
	OperationID      string `json:"operationId"`
	Name             string `json:"name"`
	SourceResourceID string `json:"sourceResourceId,omitempty"`
	SourceRevision   uint64 `json:"sourceRevision,omitempty"`
	SourceDigest     string `json:"sourceSha256,omitempty"`
	// FollowObjectLibrary fixes the library this package follows at creation.
	// It is part of the request digest so an exact retry is stable.
	FollowObjectLibrary string `json:"followObjectLibrary,omitempty"`
}

func (p PolicyPackageCreate) Valid() bool {
	return inventoryID(p.TenantID) && inventoryID(p.OperationID) && ValidPolicyPackageName(p.Name) && PolicyFollowValid(p.FollowObjectLibrary) &&
		(p.SourceResourceID == "" && p.SourceRevision == 0 && p.SourceDigest == "" || ValidPolicyPackageScope(p.TenantID, p.SourceResourceID) && p.SourceRevision != 0 && inventoryDigest(p.SourceDigest))
}

func (p PolicyPackageCreate) RequestDigest(actor string) string {
	return policyPackageHash(struct {
		Actor   string              `json:"actor"`
		Request PolicyPackageCreate `json:"request"`
	}{actor, p})
}

// PolicyPackageID gives an independently allocated resource identity to each
// admitted creation. Replaying the same operation addresses the same record.
func PolicyPackageID(tenant, actor, operation string) string {
	return "policy-package-" + policyPackageHash([3]string{tenant, actor, operation})
}

func IsManagedPolicyPackageID(id string) bool {
	digest, found := strings.CutPrefix(id, "policy-package-")
	return found && inventoryDigest(digest)
}

func ValidPolicyPackageScope(tenant, resource string) bool {
	return inventoryID(tenant) && inventoryID(resource) && !IsRoleBindingResourceID(resource) &&
		!IsObjectLibraryResourceID(resource) && !IsEgressTargetResourceID(resource)
}

func ValidPolicyPackageName(name string) bool {
	return inventoryID(name)
}

type PolicyPackageUpdate struct {
	TenantID         string
	ResourceID       string
	ExpectedRevision uint64
	ExpectedDigest   string
	Name             *string
	Draft            []byte
	Archive          bool
	// FollowObjectLibrary changes the follow declaration when non-nil. An
	// empty value stops following; validation rejects an unknown library.
	FollowObjectLibrary *string
}

func (p PolicyPackageUpdate) Valid() bool {
	return ValidPolicyPackageScope(p.TenantID, p.ResourceID) &&
		(p.Name != nil || p.Draft != nil || p.Archive || p.FollowObjectLibrary != nil) &&
		(p.FollowObjectLibrary == nil || PolicyFollowValid(*p.FollowObjectLibrary)) &&
		(p.ExpectedDigest == "" || inventoryDigest(p.ExpectedDigest)) &&
		(p.Name == nil || ValidPolicyPackageName(*p.Name)) &&
		(p.Draft == nil || len(p.Draft) > 0 && len(p.Draft) <= MaxPolicyPackageDraftBytes) &&
		(!p.Archive || p.Name == nil && p.Draft == nil)
}

// PolicyPackageRecord describes a saved draft. Its revision is independent
// from PublishedRevision and grants no authority to activate a native plan.
type PolicyPackageRecord struct {
	TenantID          string `json:"tenantId"`
	ResourceID        string `json:"resourceId"`
	Name              string `json:"name"`
	Revision          uint64 `json:"revision"`
	Draft             []byte `json:"draft"`
	DraftDigest       string `json:"draftDigest"`
	Archived          bool   `json:"archived"`
	PublishedRevision uint64 `json:"-"`
	// FollowObjectLibrary declares that a refreshed source version of this
	// library re-pins and republishes this package through the normal preview
	// and commit path. Empty keeps the package pinned to its saved references.
	FollowObjectLibrary string `json:"followObjectLibrary,omitempty"`
}

func policyPackageHash(value any) string {
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
