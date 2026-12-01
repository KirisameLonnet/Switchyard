package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const RoleBindingIntentVersion = "switchyard.role-binding.v1"
const MaxRoleBindingPrefixes = 256

var ErrRoleBinding = errors.New("invalid role binding")
var ErrRoleBindingRevision = errors.New("role binding revision changed")
var ErrRoleBindingFacts = errors.New("role binding facts are stale, incomplete or outside scope")

// A subject is local to one ingress point. A name or MAC is never a key for
// selecting another point's binding.
type RoleBindingSubject struct {
	TenantID       string `json:"tenantId"`
	NodeID         string `json:"nodeId"`
	IngressPointID string `json:"ingressPointId"`
	SubjectID      string `json:"subjectId"`
}

func (s RoleBindingSubject) Valid() bool {
	return inventoryID(s.TenantID) && inventoryID(s.NodeID) && inventoryID(s.IngressPointID) && inventoryID(s.SubjectID)
}

// Resource IDs have a reserved type prefix. Hashing the full local scope
// avoids collisions with policy resources and other ingress-point roles.
func RoleBindingResourceID(s RoleBindingSubject) string {
	raw, _ := json.Marshal(s)
	sum := sha256.Sum256(raw)
	return "role-binding-" + hex.EncodeToString(sum[:])
}

func IsRoleBindingResourceID(value string) bool {
	return strings.HasPrefix(value, "role-binding-") && inventoryDigest(strings.TrimPrefix(value, "role-binding-"))
}

// Policy package updates never replace this pinned immutable reference.
type RoleBindingPolicy struct {
	TenantID   string `json:"tenantId"`
	ResourceID string `json:"resourceId"`
	Revision   uint64 `json:"revision"`
	Digest     string `json:"digest"`
}

func (p RoleBindingPolicy) Valid() bool {
	return inventoryID(p.TenantID) && inventoryID(p.ResourceID) && !IsRoleBindingResourceID(p.ResourceID) && !IsObjectLibraryResourceID(p.ResourceID) && !IsEgressTargetResourceID(p.ResourceID) && p.Revision > 0 && inventoryDigest(p.Digest)
}

// Management selects an explicit destination domain. Local and management
// prefixes override the Internet selection, including for public-address LANs.
// Confirmation pins identity only; the native compiler must still prove the
// selected source classification and the full forwarding/return path.
type RoleBindingManagement struct {
	Interface              InventoryInterfaceReference `json:"interface"`
	ConfirmationRevision   uint64                      `json:"confirmationRevision"`
	Visibility             SubjectVisibility           `json:"visibility"`
	InternetDestinations   []netip.Prefix              `json:"internetDestinations"`
	InternalDestinations   []netip.Prefix              `json:"internalDestinations"`
	ManagementDestinations []netip.Prefix              `json:"managementDestinations"`
}

type RoleBindingIntent struct {
	SchemaVersion string                 `json:"schemaVersion"`
	Subject       RoleBindingSubject     `json:"subject"`
	Managed       bool                   `json:"managed"`
	Policy        *RoleBindingPolicy     `json:"policy,omitempty"`
	Management    *RoleBindingManagement `json:"management,omitempty"`
}

func bindingPrefixes(prefixes []netip.Prefix, required bool) bool {
	if prefixes == nil || len(prefixes) > MaxRoleBindingPrefixes || required && len(prefixes) == 0 {
		return false
	}
	for i, prefix := range prefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return false
		}
		for _, previous := range prefixes[:i] {
			if prefix.Overlaps(previous) {
				return false
			}
		}
	}
	return true
}

func (b RoleBindingIntent) Valid() bool {
	if b.SchemaVersion != RoleBindingIntentVersion || !b.Subject.Valid() {
		return false
	}
	if !b.Managed {
		return b.Policy == nil && b.Management == nil
	}
	if b.Policy == nil || !b.Policy.Valid() || b.Policy.TenantID != b.Subject.TenantID || b.Management == nil {
		return false
	}
	m := b.Management
	return m.Interface.Valid() && m.ConfirmationRevision > 0 && m.Interface.Scope.TenantID == b.Subject.TenantID && m.Interface.Scope.NodeID == b.Subject.NodeID && m.Interface.Scope.IngressPointID == b.Subject.IngressPointID &&
		(m.Visibility == SubjectIndividual || m.Visibility == SubjectAggregate) && bindingPrefixes(m.InternetDestinations, true) && bindingPrefixes(m.InternalDestinations, false) && bindingPrefixes(m.ManagementDestinations, false)
}

// Canonical freezes owned copies and sorts set-valued prefixes. Rule order
// and policy content remain inside the separately pinned policy package.
func (b RoleBindingIntent) Canonical() (RoleBindingIntent, error) {
	if !b.Valid() {
		return RoleBindingIntent{}, ErrRoleBinding
	}
	if b.Policy != nil {
		copy := *b.Policy
		b.Policy = &copy
	}
	if b.Management != nil {
		copy := *b.Management
		b.Management = &copy
		canonical := func(in []netip.Prefix) []netip.Prefix {
			out := append([]netip.Prefix{}, in...)
			slices.SortFunc(out, func(a, b netip.Prefix) int {
				if order := a.Addr().Compare(b.Addr()); order != 0 {
					return order
				}
				return a.Bits() - b.Bits()
			})
			return out
		}
		copy.InternetDestinations = canonical(copy.InternetDestinations)
		copy.InternalDestinations = canonical(copy.InternalDestinations)
		copy.ManagementDestinations = canonical(copy.ManagementDestinations)
	}
	return b, nil
}

func (b RoleBindingIntent) Digest() (string, error) {
	canonical, err := b.Canonical()
	if err != nil {
		return "", err
	}
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type RoleBindingVersion struct {
	Revision uint64
	Digest   string
	Intent   RoleBindingIntent
}

type RoleBindingChangeKind string

const (
	RoleBindingNoChange    RoleBindingChangeKind = "unchanged"
	RoleBindingBind        RoleBindingChangeKind = "bind"
	RoleBindingRebind      RoleBindingChangeKind = "rebind"
	RoleBindingUnbind      RoleBindingChangeKind = "unbind"
	RoleBindingScopeChange RoleBindingChangeKind = "management-scope"
)

type RoleBindingChange struct {
	Subject                           RoleBindingSubject     `json:"subject"`
	ResourceID                        string                 `json:"resourceId"`
	Kind                              RoleBindingChangeKind  `json:"kind"`
	ExpectedRevision                  uint64                 `json:"expectedRevision"`
	BeforeDigest                      string                 `json:"beforeDigest,omitempty"`
	AfterDigest                       string                 `json:"afterDigest"`
	BeforePolicy                      *RoleBindingPolicy     `json:"beforePolicy,omitempty"`
	AfterPolicy                       *RoleBindingPolicy     `json:"afterPolicy,omitempty"`
	BeforeManagement                  *RoleBindingManagement `json:"beforeManagement,omitempty"`
	AfterManagement                   *RoleBindingManagement `json:"afterManagement,omitempty"`
	RetainsNativeOutsideScope         bool                   `json:"retainsNativeOutsideScope"`
	RestoresNativeWithinPreviousScope bool                   `json:"restoresNativeWithinPreviousScope"`
	ExistingConnections               string                 `json:"existingConnections"`
}

// AssessRoleBindingChange is the intent difference, not a native PlanHash or
// permission to install. The store must additionally freeze capabilities,
// role registration, interface confirmation and the referenced policy version.
func AssessRoleBindingChange(current *RoleBindingVersion, expected uint64, candidate RoleBindingIntent) (RoleBindingChange, error) {
	var empty RoleBindingChange
	after, err := candidate.Canonical()
	if err != nil {
		return empty, err
	}
	if (current == nil) != (expected == 0) {
		return empty, ErrRoleBindingRevision
	}
	result := RoleBindingChange{Subject: after.Subject, ResourceID: RoleBindingResourceID(after.Subject), ExpectedRevision: expected, RetainsNativeOutsideScope: true, ExistingConnections: "preserve-until-closed-or-explicit-drain"}
	result.AfterDigest, _ = after.Digest()
	result.AfterPolicy = after.Policy
	result.AfterManagement = after.Management
	if current == nil {
		result.Kind = RoleBindingNoChange
		if after.Managed {
			result.Kind = RoleBindingBind
		}
		return result, nil
	}
	before, err := current.Intent.Canonical()
	if err != nil || current.Revision == 0 || current.Revision != expected {
		return empty, ErrRoleBindingRevision
	}
	digest, _ := before.Digest()
	if digest != current.Digest || before.Subject != after.Subject {
		return empty, ErrRoleBinding
	}
	result.BeforeDigest = digest
	result.BeforePolicy = before.Policy
	result.BeforeManagement = before.Management
	switch {
	case digest == result.AfterDigest:
		result.Kind = RoleBindingNoChange
	case !before.Managed && after.Managed:
		result.Kind = RoleBindingBind
	case before.Managed && !after.Managed:
		result.Kind = RoleBindingUnbind
		result.RestoresNativeWithinPreviousScope = true
	case before.Policy != nil && after.Policy != nil && *before.Policy != *after.Policy:
		result.Kind = RoleBindingRebind
	default:
		result.Kind = RoleBindingScopeChange
	}
	return result, nil
}

// ValidateRoleBindingIdentity checks the interface-identity prerequisite only.
// The caller must also verify role registration, source classification and
// visibility, frozen capabilities and ownership against their authorities.
// Unbinding can reference a missing old interface; its removal still needs a
// separately verified owned-object capability and native change preview.
func ValidateRoleBindingIdentity(intent RoleBindingIntent, observation InventoryObservationView, confirmation *InventoryInterfaceConfirmation, now time.Time) error {
	if !intent.Valid() {
		return ErrRoleBinding
	}
	if !intent.Managed {
		return nil
	}
	if confirmation == nil || confirmation.Revision != intent.Management.ConfirmationRevision {
		return ErrRoleBindingFacts
	}
	view, err := AssessInventoryInterfaceIdentity(intent.Management.Interface, observation, confirmation, now)
	if err != nil || view.State != InventoryIdentityConfirmed {
		return ErrRoleBindingFacts
	}
	return nil
}

type RoleBindingDestinationDisposition string

const (
	RoleBindingDestinationManaged RoleBindingDestinationDisposition = "managed"
	RoleBindingDestinationNative  RoleBindingDestinationDisposition = "retain-native"
)

// RoleBindingDestination never applies a policy outside its explicit subject
// scope. retain-native describes ownership, never an implicit direct route.
func RoleBindingDestination(intent RoleBindingIntent, subject RoleBindingSubject, destination netip.Addr) (RoleBindingDestinationDisposition, error) {
	if !intent.Valid() || !subject.Valid() || !destination.IsValid() || destination.Is4In6() {
		return "", ErrRoleBinding
	}
	if subject != intent.Subject || !intent.Managed {
		return RoleBindingDestinationNative, nil
	}
	m := intent.Management
	for _, set := range [][]netip.Prefix{m.InternalDestinations, m.ManagementDestinations} {
		for _, prefix := range set {
			if prefix.Contains(destination) {
				return RoleBindingDestinationNative, nil
			}
		}
	}
	for _, prefix := range m.InternetDestinations {
		if prefix.Contains(destination) {
			return RoleBindingDestinationManaged, nil
		}
	}
	return RoleBindingDestinationNative, nil
}
