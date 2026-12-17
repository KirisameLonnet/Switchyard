//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

const (
	linuxLocalPolicyFile   = "local-policy.json"
	linuxLocalPolicySchema = "switchyard.linux-local-policy.v1"
)

var (
	ErrLocalPolicyUnavailable = errors.New("no confirmed local policy is stored locally")
	ErrLocalPolicyMismatch    = errors.New("stored local policy does not match the confirmed activation")
)

// linuxLocalPolicyRecord persists the last confirmed local policy together
// with the activation it belongs to. The selector positions are the ones the
// node last approved, so a reboot reinstalls exactly the pre-boot state.
type linuxLocalPolicyRecord struct {
	Schema    string                  `json:"schemaVersion"`
	Permit    domain.RouteStagePermit `json:"permit"`
	Policy    domain.LinuxLocalPolicy `json:"policy"`
	Positions map[string]uint32       `json:"positions,omitempty"`
	Signature string                  `json:"signature"`
}

type linuxLocalPolicyPayload struct {
	Schema    string                  `json:"schemaVersion"`
	Permit    domain.RouteStagePermit `json:"permit"`
	Policy    domain.LinuxLocalPolicy `json:"policy"`
	Positions map[string]uint32       `json:"positions,omitempty"`
}

// RecordLocalPolicy stores the signed local policy for this activation. The
// node signature covers the policy and the approved selector positions, so a
// tampered journal is refused rather than reinstalled.
func (e RoutedExecutor) RecordLocalPolicy(permit domain.RouteStagePermit, policy domain.LinuxLocalPolicy,
	positions map[string]domain.SelectorPosition, key ed25519.PrivateKey,
) error {
	if len(key) != ed25519.PrivateKeySize || !permit.Valid() {
		return domain.ErrRouteStagePermit
	}
	journal, err := openNodeJournalRaw(e.JournalDirectory)
	if err != nil {
		return err
	}
	defer journal.close()
	encoded := make(map[string]uint32, len(positions))
	for id, position := range positions {
		encoded[id] = uint32(position)
	}
	payload, err := json.Marshal(linuxLocalPolicyPayload{Schema: linuxLocalPolicySchema, Permit: permit,
		Policy: policy, Positions: encoded})
	if err != nil {
		return err
	}
	record := linuxLocalPolicyRecord{Schema: linuxLocalPolicySchema, Permit: permit, Policy: policy, Positions: encoded,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))}
	return journal.writeRecord(linuxLocalPolicyFile, routeStageJournalLimit, record)
}

// LocalPolicyRecord returns the locally signed local policy for an activation.
func (e RoutedExecutor) LocalPolicyRecord(permit domain.RouteStagePermit, key ed25519.PrivateKey,
) (domain.LinuxLocalPolicy, map[string]domain.SelectorPosition, bool) {
	if len(key) != ed25519.PrivateKeySize || !permit.Valid() {
		return domain.LinuxLocalPolicy{}, nil, false
	}
	journal, err := openNodeJournalRaw(e.JournalDirectory)
	if err != nil {
		return domain.LinuxLocalPolicy{}, nil, false
	}
	defer journal.close()
	return readLocalPolicyRecord(journal, permit, key)
}

func readLocalPolicyRecord(journal *nodeJournal, permit domain.RouteStagePermit, key ed25519.PrivateKey,
) (domain.LinuxLocalPolicy, map[string]domain.SelectorPosition, bool) {
	var record linuxLocalPolicyRecord
	found, err := journal.readRecord(linuxLocalPolicyFile, routeStageJournalLimit, &record)
	if err != nil || !found || record.Schema != linuxLocalPolicySchema || !record.Permit.Equal(permit) {
		return domain.LinuxLocalPolicy{}, nil, false
	}
	payload, err := json.Marshal(linuxLocalPolicyPayload{Schema: record.Schema, Permit: record.Permit,
		Policy: record.Policy, Positions: record.Positions})
	signature, decodeErr := base64.RawURLEncoding.Strict().DecodeString(record.Signature)
	if err != nil || decodeErr != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), payload, signature) {
		return domain.LinuxLocalPolicy{}, nil, false
	}
	positions := make(map[string]domain.SelectorPosition, len(record.Positions))
	for id, position := range record.Positions {
		positions[id] = domain.SelectorPosition(position)
	}
	return record.Policy, positions, true
}

// RestoreLocalPolicy reinstalls a locally signed local policy during an
// offline restore. Every selector group must match the activation's published
// groups, so a stale or foreign policy cannot silently change local routing.
func (e RoutedExecutor) RestoreLocalPolicy(ctx context.Context,
	activation domain.LinuxRoutedProgram, policy domain.LinuxLocalPolicy, positions map[string]domain.SelectorPosition,
) (linuxnft.LocalPolicyObservation, error) {
	var empty linuxnft.LocalPolicyObservation
	if e.LocalLease == nil {
		return empty, ErrLocalPolicyUnavailable
	}
	if !localPolicyBelongsToActivation(policy, activation) {
		return empty, ErrLocalPolicyMismatch
	}
	if _, err := linuxnft.ActivateLocalPolicy(ctx, e.NFTPath, *e.LocalLease, policy); err != nil {
		return empty, err
	}
	for id, position := range positions {
		if err := linuxnft.SetLocalSelector(ctx, e.NFTPath, *e.LocalLease, policy, id, position); err != nil {
			return empty, err
		}
	}
	observation, err := linuxnft.ObserveLocalPolicy(ctx, e.NFTPath, *e.LocalLease)
	if err != nil {
		return empty, err
	}
	return observation, nil
}

// localPolicyBelongsToActivation proves the local policy reuses exactly the
// activation's selector groups, so one switch moves both directions.
func localPolicyBelongsToActivation(policy domain.LinuxLocalPolicy, activation domain.LinuxRoutedProgram) bool {
	if len(policy.Selectors) == 0 && len(policy.Routes) == 0 {
		return false
	}
	for _, group := range policy.Selectors {
		activated, ok := compiler.LinuxSelectorGroupOf(activation, group.ID)
		if !ok || !sameLocalSelectorGroup(activated, group) {
			return false
		}
	}
	for _, route := range policy.Routes {
		if route.SelectorID == "" {
			if !compiler.LocalFixedRouteMatchesRouting(route, activation) {
				return false
			}
			continue
		}
		if _, ok := compiler.LinuxSelectorGroupOf(activation, route.SelectorID); !ok {
			return false
		}
	}
	return true
}

func sameLocalSelectorGroup(a, b domain.LinuxSelectorGroup) bool {
	if a.ID != b.ID || a.Family != b.Family || a.Initial != b.Initial || len(a.Candidates) != len(b.Candidates) {
		return false
	}
	for index := range a.Candidates {
		if a.Candidates[index] != b.Candidates[index] {
			return false
		}
	}
	return true
}

// LocalPolicyConfig is the node's private declaration of local-originated
// traffic classes. It is resolved against the activation's published selector
// candidates, so the local direction never invents an unapproved egress.
type LocalPolicyConfig domain.LinuxLocalPolicy

// InstallLocalPolicy resolves and installs the node's local policy for a
// confirmed activation, then stores the signed record for offline restore.
// It is a no-op when the node declares no local lease or no classes.
func (e RoutedExecutor) InstallLocalPolicy(ctx context.Context, permit domain.RouteStagePermit,
	program domain.LinuxRoutedProgram, declared domain.LinuxLocalPolicy, key ed25519.PrivateKey,
) (linuxnft.LocalPolicyObservation, error) {
	var empty linuxnft.LocalPolicyObservation
	if e.LocalLease == nil || len(declared.Classes) == 0 || len(program.Selectors) == 0 {
		return empty, nil
	}
	resolved, err := compiler.ResolveLinuxLocalPolicy(declared, localEgressesOf(program))
	if err != nil {
		return empty, err
	}
	if !compiler.LocalPolicyMatchesRouting(&resolved, program) {
		return empty, ErrLocalPolicyMismatch
	}
	if _, err := linuxnft.ActivateLocalPolicy(ctx, e.NFTPath, *e.LocalLease, resolved); err != nil {
		return empty, err
	}
	positions := make(map[string]domain.SelectorPosition, len(resolved.Selectors))
	for _, group := range resolved.Selectors {
		positions[group.ID] = group.Initial
	}
	if err := e.RecordLocalPolicy(permit, resolved, positions, key); err != nil {
		return empty, err
	}
	return linuxnft.ObserveLocalPolicy(ctx, e.NFTPath, *e.LocalLease)
}

// localEgressesOf derives the local selector inputs from the activation's own
// published candidates. A global egress registry is deliberately not used: the
// activation is the only authority for which egresses may carry traffic.
func localEgressesOf(program domain.LinuxRoutedProgram) []compiler.LinuxLocalEgress {
	seen := make(map[string]bool)
	var out []compiler.LinuxLocalEgress
	for _, group := range program.Selectors {
		for _, candidate := range group.Candidates {
			if seen[candidate.EgressID] {
				continue
			}
			seen[candidate.EgressID] = true
			egress := compiler.LinuxLocalEgress{ID: candidate.EgressID, LeaseID: candidate.LeaseID,
				Interface: candidate.Interface, Gateway: candidate.Gateway, Mark: candidate.Mark, Mask: candidate.Mask,
				Table: candidate.Table}
			if candidate.WireGuard != nil {
				peer := *candidate.WireGuard
				egress.WireGuard = &domain.LinuxWireGuardPath{Local: peer}
			}
			out = append(out, egress)
		}
	}
	return out
}

// InstallConfirmedLocalPolicy is the node-side entry used by the follower. It
// re-reads the recorded activation so the local policy is resolved against the
// exact published groups of that confirmed permit, never an operator copy.
func (e RoutedExecutor) InstallConfirmedLocalPolicy(ctx context.Context, permit domain.RouteStagePermit,
	declared domain.LinuxLocalPolicy, key ed25519.PrivateKey,
) error {
	if e.LocalLease == nil || len(declared.Classes) == 0 || len(key) != ed25519.PrivateKeySize {
		return nil
	}
	journal, err := openRouteNodeJournal(e.JournalDirectory, permit.Assignment, key)
	if err != nil {
		return err
	}
	defer journal.close()
	record, found, artifact, err := e.readLinuxActivation(journal, linuxActivationFile(permit), permit, key)
	if err != nil || !found || artifact.Linux == nil || record.Receipt == nil {
		return ErrLocalPolicyUnavailable
	}
	_, err = e.InstallLocalPolicy(ctx, permit, artifact.Linux.EffectiveProgram(), declared, key)
	return err
}
