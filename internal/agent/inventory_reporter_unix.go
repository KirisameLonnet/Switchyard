//go:build linux || freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"

	"switchyard/internal/domain"
)

var ErrInventoryReporter = errors.New("native inventory reporter state or continuity is unavailable")

type NativeInventoryInterface struct {
	// Continuity is local native-object evidence, never an interface name,
	// address or an authentication identity. Empty means identity is uncertain.
	Continuity  string                    `json:"continuity"`
	Interface   domain.InventoryInterface `json:"interface"`
	kernelIndex uint32
}

type NativeInventoryCensus struct {
	NativeVersion         string                             `json:"nativeVersion"`
	BootID                string                             `json:"bootId"`
	Interfaces            []NativeInventoryInterface         `json:"interfaces"`
	Clients               *NativeClientCensus                `json:"clients,omitempty"`
	DNSRuntime            []domain.DNSRuntimeObservation     `json:"dnsRuntime,omitempty"`
	Forwarding            []nativeForwardingSample           `json:"-"`
	LinuxMesh             *domain.InventoryLinuxMeshCapacity `json:"-"`
	pfContinuationVersion uint16
}

type inventoryInterfaceLease struct {
	InterfaceID string `json:"interfaceId"`
	Continuity  string `json:"continuity,omitempty"`
	Retired     bool   `json:"retired"`
}

type inventoryReporterRecord struct {
	Version string                              `json:"schemaVersion"`
	Scope   domain.NodeRecoveryScope            `json:"scope"`
	Leases  []inventoryInterfaceLease           `json:"leases"`
	Pending []domain.SignedInventoryObservation `json:"pending"`
}

type signedInventoryReporterRecord struct {
	Record    inventoryReporterRecord `json:"record"`
	Signature string                  `json:"signature"`
}

type InventoryReporter struct {
	JournalDirectory    string
	Scope               domain.InventoryObservationScope
	Source              domain.InventorySource
	AuthorityID         string
	AuthorityEpoch      string
	AuthorityGeneration uint64
	// MinRefreshInterval, when positive, skips publishing a new signed
	// observation while the remote observation is still from the same boot,
	// authority, and identical snapshot hash within this interval.
	MinRefreshInterval time.Duration
}

type InventoryReporterTransport struct {
	Cursor func(context.Context) (domain.InventoryObservationCursor, error)
	Record func(context.Context, domain.SignedInventoryObservation) error
}

const inventoryReporterFile = "inventory-reporter.json"
const inventoryReporterLimit = 4 << 20

// ReportInventory keeps the native identity map and exact pending envelope in
// one signed durable file before sending. An unknown ACK replays that original
// without refreshing its time. Discovery never writes roles or routing state.
func (r InventoryReporter) ReportInventory(ctx context.Context, key ed25519.PrivateKey, transport InventoryReporterTransport,
	collect func(context.Context) (NativeInventoryCensus, error),
) (domain.SignedInventoryObservation, error) {
	var empty domain.SignedInventoryObservation
	if ctx == nil || len(key) != ed25519.PrivateKeySize || !r.Scope.Valid() || !r.Source.Valid() || r.AuthorityID == "" ||
		r.AuthorityEpoch == "" || r.AuthorityGeneration == 0 || transport.Cursor == nil || transport.Record == nil || collect == nil {
		return empty, ErrInventoryReporter
	}
	journal, err := openNodeJournalRaw(r.JournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	state, found, err := readInventoryReporter(journal, r.Scope.NodeRecoveryScope, key)
	if err != nil {
		return empty, err
	}
	remote, err := transport.Cursor(ctx)
	if err != nil {
		return empty, err
	}
	census, err := collect(ctx)
	if err != nil || !domain.ValidInventoryBootID(census.BootID) {
		return empty, errors.Join(ErrInventoryReporter, err)
	}
	if !found {
		if remote.LastObservation != nil {
			return empty, ErrInventoryReporter
		}
		state = inventoryReporterRecord{Version: "switchyard.inventory-reporter.v1", Scope: r.Scope.NodeRecoveryScope, Leases: []inventoryInterfaceLease{}, Pending: []domain.SignedInventoryObservation{}}
	}
	for i, proof := range state.Pending {
		o := proof.Observation
		if o.Scope != r.Scope || o.Source != r.Source {
			continue
		}
		if o.AuthorityID == r.AuthorityID && o.AuthorityEpoch == r.AuthorityEpoch && o.AuthorityGeneration == r.AuthorityGeneration && o.BootID == census.BootID {
			if err := transport.Record(ctx, proof); err != nil {
				return empty, err
			}
			state.Pending = append(state.Pending[:i], state.Pending[i+1:]...)
			if err := writeInventoryReporter(journal, state, key); err != nil {
				return empty, err
			}
			return proof, nil
		}
		raw, _ := json.Marshal(proof)
		sum := sha256.Sum256(raw)
		if err := writeStageArchiveLimit(journal, "inventory-retired-"+hex.EncodeToString(sum[:])+".json", InventoryEnvelopeStorageLimit, proof); err != nil {
			return empty, err
		}
		state.Pending = append(state.Pending[:i], state.Pending[i+1:]...)
		break
	}
	previous, sequence := "", uint64(1)
	if remote.NodeBootID == census.BootID {
		previous = remote.PreviousNodeBootID
	} else {
		previous = remote.NodeBootID
	}
	if remote.LastObservation != nil {
		last := remote.LastObservation.Observation
		if last.Scope != r.Scope || last.Source != r.Source {
			return empty, ErrInventoryReporter
		}
		if last.BootID == census.BootID {
			if last.Sequence == math.MaxUint64 {
				return empty, ErrInventoryReporter
			}
			sequence = last.Sequence + 1
		}
	}
	active := make(map[string]int, len(state.Leases))
	for i, lease := range state.Leases {
		if !lease.Retired && lease.Continuity != "" {
			active[lease.Continuity] = i
		}
	}
	seen := make(map[string]bool, len(census.Interfaces))
	snapshot := domain.InventorySnapshot{NativeVersion: census.NativeVersion, Complete: true, Visibility: domain.SubjectVisibilityUnknown, Interfaces: make([]domain.InventoryInterface, 0, len(census.Interfaces))}
	snapshot.DNSRuntime = census.DNSRuntime
	if r.Source.Kind == domain.InventoryOPNsenseConfigd && r.Scope.NamespaceID == "root" {
		snapshot.PFContinuationVersion = census.pfContinuationVersion
	}
	byIndex := map[uint32]string{}
	for _, native := range census.Interfaces {
		item := native.Interface
		if native.Continuity != "" && seen[native.Continuity] {
			return empty, ErrInventoryReporter
		}
		seen[native.Continuity] = true
		if index, exists := active[native.Continuity]; native.Continuity != "" && exists {
			item.InterfaceID = state.Leases[index].InterfaceID
		} else {
			item.InterfaceID = uuid.NewString()
			state.Leases = append(state.Leases, inventoryInterfaceLease{InterfaceID: item.InterfaceID, Continuity: native.Continuity})
		}
		snapshot.Interfaces = append(snapshot.Interfaces, item)
		if native.kernelIndex != 0 {
			byIndex[native.kernelIndex] = item.InterfaceID
		}
	}
	if r.Source.Kind == domain.InventoryLinuxNetlink || r.Source.Kind == domain.InventoryOpenWrtNetifd || r.Source.Kind == domain.InventoryOPNsenseConfigd {
		snapshot.Forwarding = projectNativeForwarding(census.Forwarding, byIndex)
	}
	if r.Source.Kind == domain.InventoryLinuxNetlink {
		snapshot.LinuxMesh = census.LinuxMesh
	}
	for i := range state.Leases {
		lease := &state.Leases[i]
		if !lease.Retired && (lease.Continuity == "" || !seen[lease.Continuity]) {
			lease.Retired = true
		}
	}
	sort.Slice(snapshot.Interfaces, func(i, j int) bool { return snapshot.Interfaces[i].InterfaceID < snapshot.Interfaces[j].InterfaceID })
	snapshot.Clients, err = projectNativeClients(census.Clients, snapshot.Interfaces, r.Scope, r.Source)
	if err != nil {
		return empty, err
	}
	sort.Slice(state.Leases, func(i, j int) bool { return state.Leases[i].InterfaceID < state.Leases[j].InterfaceID })
	hash, err := snapshot.Hash()
	if err != nil && (len(snapshot.DNSRuntime) != 0 || len(snapshot.Forwarding) != 0 || snapshot.LinuxMesh != nil) {
		// Keep the ordinary census reportable if optional native evidence
		// exceeds the existing snapshot capacity.
		snapshot.DNSRuntime = nil
		snapshot.Forwarding = nil
		snapshot.LinuxMesh = nil
		hash, err = snapshot.Hash()
	}
	if err != nil && census.Clients != nil && census.Clients.automatic {
		// Losing optional discovery evidence must keep the interface and
		// node census reportable. An omitted census makes no coverage claim.
		snapshot.Clients = nil
		hash, err = snapshot.Hash()
	}
	if err != nil {
		return empty, err
	}
	if r.MinRefreshInterval > 0 && remote.LastObservation != nil {
		last := remote.LastObservation.Observation
		if last.Scope == r.Scope && last.Source == r.Source &&
			last.AuthorityID == r.AuthorityID && last.AuthorityEpoch == r.AuthorityEpoch &&
			last.AuthorityGeneration == r.AuthorityGeneration && last.BootID == census.BootID &&
			last.SnapshotHash == hash {
			if observedAt, parseErr := time.Parse(time.RFC3339Nano, last.ObservedAt); parseErr == nil {
				if age := time.Since(observedAt); age >= 0 && age < r.MinRefreshInterval {
					return *remote.LastObservation, nil
				}
			}
		}
	}
	observation := domain.InventoryObservation{SchemaVersion: domain.InventoryObservationVersion, AuthorityID: r.AuthorityID, AuthorityEpoch: r.AuthorityEpoch,
		AuthorityGeneration: r.AuthorityGeneration, Scope: r.Scope, Source: r.Source, BootID: census.BootID, PreviousBootID: previous, Sequence: sequence,
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), SnapshotHash: hash, Snapshot: snapshot}
	proof, err := domain.SignInventoryObservation(observation, key)
	if err != nil {
		return empty, err
	}
	state.Pending = append(state.Pending, proof)
	if err := writeInventoryReporter(journal, state, key); err != nil {
		return empty, err
	}
	if err := transport.Record(ctx, proof); err != nil {
		return empty, err
	}
	state.Pending = state.Pending[:len(state.Pending)-1]
	if err := writeInventoryReporter(journal, state, key); err != nil {
		return empty, err
	}
	return proof, nil
}

const InventoryEnvelopeStorageLimit = domain.MaxInventorySnapshotBytes + 8192

func readInventoryReporter(journal *nodeJournal, scope domain.NodeRecoveryScope, key ed25519.PrivateKey) (inventoryReporterRecord, bool, error) {
	var stored signedInventoryReporterRecord
	found, err := journal.readRecord(inventoryReporterFile, inventoryReporterLimit, &stored)
	if err != nil || !found {
		return stored.Record, found, err
	}
	raw, err := json.Marshal(stored.Record)
	signature, decodeErr := base64.RawURLEncoding.Strict().DecodeString(stored.Signature)
	state := stored.Record
	if err != nil || decodeErr != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), raw, signature) || state.Version != "switchyard.inventory-reporter.v1" ||
		state.Scope != scope || state.Leases == nil || state.Pending == nil || len(state.Pending) > 128 {
		return inventoryReporterRecord{}, false, ErrInventoryReporter
	}
	active := map[string]bool{}
	for i, lease := range state.Leases {
		id, err := uuid.Parse(lease.InterfaceID)
		if err != nil || id.String() != lease.InterfaceID || id == uuid.Nil || i > 0 && state.Leases[i-1].InterfaceID >= lease.InterfaceID || len(lease.Continuity) > 256 {
			return inventoryReporterRecord{}, false, ErrInventoryReporter
		}
		if !lease.Retired && lease.Continuity != "" {
			if active[lease.Continuity] {
				return inventoryReporterRecord{}, false, ErrInventoryReporter
			}
			active[lease.Continuity] = true
		}
	}
	signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	for _, proof := range state.Pending {
		if proof.Verify(proof.Observation.AuthorityID, signer) != nil {
			return inventoryReporterRecord{}, false, ErrInventoryReporter
		}
	}
	return state, true, nil
}

func writeInventoryReporter(journal *nodeJournal, state inventoryReporterRecord, key ed25519.PrivateKey) error {
	if len(state.Pending) > 128 {
		return ErrInventoryReporter
	}
	raw, err := json.Marshal(state)
	if err != nil || len(raw) > inventoryReporterLimit-256 {
		return ErrInventoryReporter
	}
	signed := signedInventoryReporterRecord{Record: state, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}
	return journal.writeRecord(inventoryReporterFile, inventoryReporterLimit, signed)
}
