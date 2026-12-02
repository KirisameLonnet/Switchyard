package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
)

var (
	ErrObjectLibraryOperation    = errors.New("object library operation already has a different request")
	ErrObjectLibraryNameRevision = errors.New("object library name revision changed")
	ErrObjectLibraryArchived     = errors.New("object library is archived")
	ErrObjectLibraryInUse        = errors.New("object library is referenced by a policy or a device")
)

type ObjectLibraryCreate struct {
	TenantID    string
	Name        string
	OperationID string
}

func (r ObjectLibraryCreate) Valid() bool {
	return inventoryID(r.TenantID) && inventoryID(r.Name) && inventoryID(r.OperationID)
}

func (r ObjectLibraryCreate) LibraryID(actor string) string {
	return "library-" + objectLibraryLifecycleDigest("allocate", [3]string{r.TenantID, actor, r.OperationID})
}

func (r ObjectLibraryCreate) RequestDigest(actor string) string {
	return objectLibraryLifecycleDigest("create", struct {
		Actor   string
		Request ObjectLibraryCreate
	}{actor, r})
}

type ObjectLibraryRename struct {
	ObjectLibraryScope
	Name             string
	ExpectedRevision uint64
	OperationID      string
}

func (r ObjectLibraryRename) Valid() bool {
	return r.ObjectLibraryScope.Valid() && inventoryID(r.Name) && inventoryID(r.OperationID) && r.ExpectedRevision < math.MaxUint64
}

func (r ObjectLibraryRename) RequestDigest(actor string) string {
	return objectLibraryLifecycleDigest("rename", struct {
		Actor   string
		Request ObjectLibraryRename
	}{actor, r})
}

type ObjectLibraryArchive struct {
	ObjectLibraryScope
	ExpectedRevision uint64
	OperationID      string
}

func (r ObjectLibraryArchive) Valid() bool {
	return r.ObjectLibraryScope.Valid() && r.ExpectedRevision > 0 && r.ExpectedRevision < math.MaxUint64 && inventoryID(r.OperationID)
}

func (r ObjectLibraryArchive) RequestDigest(actor string) string {
	return objectLibraryLifecycleDigest("archive", struct {
		Actor   string
		Request ObjectLibraryArchive
	}{actor, r})
}

type ObjectLibraryMetadata struct {
	TenantID  string `json:"tenantId"`
	LibraryID string `json:"libraryId"`
	Name      string `json:"name"`
	Revision  uint64 `json:"revision"`
	Archived  bool   `json:"archived,omitempty"`
}

type ObjectLibraryReferences struct {
	Policies []ObjectLibraryPolicyReference
	Devices  []RoleBindingSubject
}

type ObjectLibraryPolicyReference struct {
	ResourceID        string
	Name              string
	DraftRevision     uint64
	PublishedRevision uint64
}

func (m ObjectLibraryMetadata) Valid() bool {
	return (ObjectLibraryScope{TenantID: m.TenantID, LibraryID: m.LibraryID}).Valid() && inventoryID(m.Name)
}

func objectLibraryLifecycleDigest(kind string, value any) string {
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(append([]byte("switchyard.object-library."+kind+".v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
