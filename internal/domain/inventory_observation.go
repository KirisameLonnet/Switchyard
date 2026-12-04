package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const InventoryObservationVersion = "switchyard.inventory-observation.v1"
const InventorySnapshotLifetime = 2 * time.Minute
const MaxInventorySnapshotBytes = 256 << 10

var ErrInventoryObservation = errors.New("invalid signed native inventory observation")
var ErrInventorySequence = errors.New("native inventory observation is stale, out of order or from a retired boot")

type InventoryObservationScope struct {
	NodeRecoveryScope
	IngressPointID string `json:"ingressPointId"`
}

func (s InventoryObservationScope) Valid() bool {
	return inventoryID(s.TenantID) && inventoryID(s.NodeID) && inventoryID(s.NamespaceID) && inventoryID(s.IngressPointID)
}

type InventorySourceKind string

const (
	InventoryLinuxNetlink    InventorySourceKind = "linux-netlink"
	InventoryOpenWrtNetifd   InventorySourceKind = "openwrt-netifd"
	InventoryOPNsenseConfigd InventorySourceKind = "opnsense-configd"
)

// InventorySource identifies a native collector and its local configuration
// scope. It records origin and cannot authenticate a caller or select a role.
type InventorySource struct {
	Kind      InventorySourceKind `json:"kind"`
	NativeKey string              `json:"nativeKey"`
}

func (s InventorySource) Valid() bool {
	if !inventoryID(s.NativeKey) {
		return false
	}
	switch s.Kind {
	case InventoryLinuxNetlink, InventoryOpenWrtNetifd, InventoryOPNsenseConfigd:
		return true
	}
	return false
}

type InventoryLink string

const (
	InventoryLinkUp      InventoryLink = "up"
	InventoryLinkDown    InventoryLink = "down"
	InventoryLinkUnknown InventoryLink = "unknown"
)

type InventoryInterfaceIdentity string

const (
	InventoryInterfaceKnown     InventoryInterfaceIdentity = "known"
	InventoryInterfaceUncertain InventoryInterfaceIdentity = "uncertain"
)

// InventoryInterface carries assigned interface identity separately from
// names, native configuration keys and other observed attributes.
type InventoryInterface struct {
	InterfaceID       string                       `json:"interfaceId"`
	Identity          InventoryInterfaceIdentity   `json:"identity"`
	NativeConfigID    string                       `json:"nativeConfigId,omitempty"`
	NativeName        string                       `json:"nativeName"`
	NativeDescription string                       `json:"nativeDescription"`
	AddressFamilies   []string                     `json:"addressFamilies"`
	Link              InventoryLink                `json:"link"`
	MTU               uint32                       `json:"mtu"`
	EgressPaths       []InventoryEgressPath        `json:"egressPaths,omitempty"`
	WireGuard         *InventoryWireGuardInterface `json:"wireGuard,omitempty"`
}

type InventorySnapshot struct {
	NativeVersion         string                      `json:"nativeVersion,omitempty"`
	Complete              bool                        `json:"complete"`
	Visibility            SubjectVisibility           `json:"visibility"`
	Interfaces            []InventoryInterface        `json:"interfaces"`
	Clients               *InventoryClientCensus      `json:"clients,omitempty"`
	DNSRuntime            []DNSRuntimeObservation     `json:"dnsRuntime,omitempty"`
	Forwarding            []InventoryForwardingSample `json:"forwarding,omitempty"`
	LinuxMesh             *InventoryLinuxMeshCapacity `json:"linuxMesh,omitempty"`
	PFContinuationVersion uint16                      `json:"pfContinuationVersion,omitempty"`
}

// Hash validates the canonical full-snapshot contract before digesting it.
func (s InventorySnapshot) Hash() (string, error) {
	if !s.Complete || s.Interfaces == nil || len(s.Interfaces) > 4096 || s.NativeVersion != "" && !inventoryID(s.NativeVersion) {
		return "", ErrInventoryObservation
	}
	switch s.Visibility {
	case SubjectIndividual, SubjectAggregate, SubjectVisibilityUnknown:
	default:
		return "", ErrInventoryObservation
	}
	nativeKeys := make(map[string]bool, len(s.Interfaces))
	for i, item := range s.Interfaces {
		if !item.valid() || i > 0 && s.Interfaces[i-1].InterfaceID >= item.InterfaceID ||
			item.NativeConfigID != "" && nativeKeys[item.NativeConfigID] {
			return "", ErrInventoryObservation
		}
		if item.NativeConfigID != "" {
			nativeKeys[item.NativeConfigID] = true
		}
	}
	if !s.Clients.valid(s.Interfaces) || !validDNSRuntimeEntries(s.DNSRuntime) || !validForwardingSamples(s.Forwarding, s.Interfaces) ||
		s.LinuxMesh != nil && !s.LinuxMesh.Valid() {
		return "", ErrInventoryObservation
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > MaxInventorySnapshotBytes {
		return "", ErrInventoryObservation
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func (i InventoryInterface) valid() bool {
	if !inventoryID(i.InterfaceID) || !inventoryID(i.NativeName) ||
		!inventoryText(i.NativeDescription) || i.AddressFamilies == nil || len(i.AddressFamilies) > 2 ||
		i.NativeConfigID != "" && !inventoryID(i.NativeConfigID) {
		return false
	}
	switch i.Identity {
	case InventoryInterfaceKnown:
		if i.NativeConfigID == "" {
			return false
		}
	case InventoryInterfaceUncertain:
	default:
		return false
	}
	switch i.Link {
	case InventoryLinkUp, InventoryLinkDown, InventoryLinkUnknown:
	default:
		return false
	}
	for n, family := range i.AddressFamilies {
		if family != "ipv4" && family != "ipv6" || n > 0 && i.AddressFamilies[n-1] >= family {
			return false
		}
	}
	return i.validEgressPaths() && i.WireGuard.valid()
}

func inventoryID(v string) bool {
	return v != "" && strings.TrimSpace(v) == v && inventoryText(v)
}

func inventoryText(v string) bool {
	return len(v) <= 256 && utf8.ValidString(v) && !strings.ContainsFunc(v, unicode.IsControl)
}

type InventoryObservation struct {
	SchemaVersion       string                    `json:"schemaVersion"`
	AuthorityID         string                    `json:"authorityId"`
	AuthorityEpoch      string                    `json:"authorityEpoch"`
	AuthorityGeneration uint64                    `json:"authorityGeneration"`
	Scope               InventoryObservationScope `json:"scope"`
	Source              InventorySource           `json:"source"`
	BootID              string                    `json:"bootId"`
	PreviousBootID      string                    `json:"previousBootId,omitempty"`
	Sequence            uint64                    `json:"sequence"`
	ObservedAt          string                    `json:"observedAt"`
	SnapshotHash        string                    `json:"snapshotHash"`
	Snapshot            InventorySnapshot         `json:"snapshot"`
}

type SignedInventoryObservation struct {
	Observation InventoryObservation `json:"observation"`
	Signature   string               `json:"signature"`
}

func (o InventoryObservation) Time() time.Time {
	stamp, err := time.Parse(time.RFC3339Nano, o.ObservedAt)
	if err != nil || stamp.UTC().Format(time.RFC3339Nano) != o.ObservedAt {
		return time.Time{}
	}
	return stamp
}

func (o InventoryObservation) FreshAt(now time.Time) bool {
	stamp := o.Time()
	return !stamp.IsZero() && !stamp.After(now.Add(2*time.Second)) && stamp.Add(InventorySnapshotLifetime).After(now)
}

func ValidInventoryBootID(id string) bool {
	value, err := uuid.Parse(id)
	return err == nil && value != uuid.Nil && value.String() == id
}

func (o InventoryObservation) signable() ([]byte, error) {
	observedAt := o.Time()
	if o.SchemaVersion != InventoryObservationVersion || !inventoryID(o.AuthorityID) || !inventoryID(o.AuthorityEpoch) ||
		o.AuthorityGeneration == 0 || !o.Scope.Valid() || !o.Source.Valid() || !ValidInventoryBootID(o.BootID) ||
		o.PreviousBootID != "" && (o.PreviousBootID == o.BootID || !ValidInventoryBootID(o.PreviousBootID)) ||
		o.Sequence == 0 || observedAt.IsZero() {
		return nil, ErrInventoryObservation
	}
	digest, err := o.Snapshot.Hash()
	if err != nil || o.SnapshotHash != digest || !o.validDNSRuntime() ||
		o.Snapshot.LinuxMesh != nil && o.Source.Kind != InventoryLinuxNetlink ||
		o.Snapshot.PFContinuationVersion != 0 && (o.Source.Kind != InventoryOPNsenseConfigd || o.Scope.NamespaceID != "root") {
		return nil, ErrInventoryObservation
	}
	for _, sample := range o.Snapshot.Forwarding {
		if !sample.MatchesSource(o.Source.Kind) {
			return nil, ErrInventoryObservation
		}
	}
	for _, item := range o.Snapshot.Interfaces {
		if !item.egressPathsMatchSource(o.Source.Kind) || !item.WireGuard.handshakesAt(observedAt) {
			return nil, ErrInventoryObservation
		}
	}
	if o.Snapshot.Clients != nil {
		for _, client := range o.Snapshot.Clients.Clients {
			if client.CandidateID != InventoryClientFingerprint(o.Scope, o.Source, client) {
				return nil, ErrInventoryObservation
			}
		}
	}
	return json.Marshal(o)
}

func SignInventoryObservation(observation InventoryObservation, key ed25519.PrivateKey) (SignedInventoryObservation, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedInventoryObservation{}, ErrInventoryObservation
	}
	raw, err := observation.signable()
	if err != nil {
		return SignedInventoryObservation{}, err
	}
	return SignedInventoryObservation{Observation: observation, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedInventoryObservation) Verify(authority string, signer NodeRecoverySigner) error {
	if s.Observation.AuthorityID != authority || s.Observation.Scope.NodeRecoveryScope != signer.Scope {
		return ErrInventoryObservation
	}
	raw, err := s.Observation.signable()
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrInventoryObservation
	}
	return nil
}

type InventoryFreshness string

const (
	InventoryUnknown InventoryFreshness = "unknown"
	InventoryFresh   InventoryFreshness = "fresh"
	InventoryStale   InventoryFreshness = "stale"
)

type InventoryObservationView struct {
	Freshness       InventoryFreshness          `json:"freshness"`
	LastObservation *SignedInventoryObservation `json:"lastObservation,omitempty"`
}

type InventoryObservationCursor struct {
	NodeBootID         string
	PreviousNodeBootID string
	LastObservation    *SignedInventoryObservation
}
