//go:build freebsd

package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

const opnsensePolicyJournal = "opnsense-policy.json"
const opnsensePolicyJournalLimit = 4 << 20

type opnsensePolicyRecord struct {
	SchemaVersion    string                           `json:"schemaVersion"`
	AuthorityID      string                           `json:"authorityId,omitempty"`
	Phase            string                           `json:"phase"`
	Permit           domain.OPNsensePlanPermit        `json:"permit"`
	Preparation      domain.OPNsensePolicyPreparation `json:"preparation"`
	Management       string                           `json:"managementPathSha256"`
	DNSRetryBaseline string                           `json:"dnsRetryBaselineSha256,omitempty"`
	PreparedAt       time.Time                        `json:"preparedAt"`
	Deadline         time.Time                        `json:"deadline"`
	Result           *OPNsenseInstallResult           `json:"result,omitempty"`
	Previous         *opnsensePolicyRecord            `json:"previous,omitempty"`
	Stage            *opnsensePolicyStage             `json:"stage,omitempty"`
	// Selection is the local selector position this node last authorized for
	// each group of this version. A same-version replay adopts exactly these
	// positions; the published program's initial is never re-applied over an
	// operator's supported switch.
	Selection map[string]domain.SelectorPosition `json:"selection,omitempty"`
}

func (r opnsensePolicyRecord) valid() bool {
	expiry, err := time.Parse(time.RFC3339, r.Permit.ExpiresAt)
	if err != nil || r.SchemaVersion != "switchyard.opnsense-policy-journal.v2" || !compiler.ValidOPNsensePolicyPreparation(r.Preparation) || !validJournalDigest(r.Management) || r.PreparedAt.IsZero() || !r.Deadline.After(r.PreparedAt) || r.Deadline.Sub(r.PreparedAt) > 90*time.Second || r.Deadline.After(expiry) || r.Permit.NodeFence == 0 {
		return false
	}
	m := r.Preparation.Program.Model
	p := r.Permit
	if r.DNSRetryBaseline != "" && (!validJournalDigest(r.DNSRetryBaseline) || r.Preparation.DNS == nil || p.ExpectedCurrentRevision != 0) {
		return false
	}
	if m.TenantID != p.TenantID || m.NodeID != p.NodeID || m.NamespaceID != p.NamespaceID || len(p.Leases) != 1 || p.Leases[0] != (domain.OPNsenseRuleLease{UUID: m.Lease.AnchorUUID, Lease: m.Lease.ID}) {
		return false
	}
	if r.Previous != nil && (r.Previous.Previous != nil || !r.Previous.valid() || r.Previous.Phase != "verified") {
		return false
	}
	if !r.validStage() {
		return false
	}
	switch r.Phase {
	case "protecting", "activating", "restoring", "restored", "conflict":
		return r.Result == nil
	case "verified":
		return r.Result != nil && r.Previous == nil && r.Result.PlanHash == p.PlanHash && r.Result.TargetRevision == p.TargetRevision && r.Result.NodeFence == p.NodeFence && r.Result.OperationID == p.OperationID && r.Result.Management == r.Management && validJournalDigest(r.Result.RulesDigest)
	}
	return false
}

func (r opnsensePolicyRecord) nativePreparation() domain.OPNsensePolicyPreparation {
	p := r.Preparation
	if r.DNSRetryBaseline != "" {
		dns := *p.DNS
		dns.Native.BaselineSHA256 = r.DNSRetryBaseline
		p.DNS = &dns
	}
	return p
}

func (r opnsensePolicyRecord) save(j *nodeJournal) error {
	if !r.valid() {
		return ErrJournal
	}
	return j.writeRecord(opnsensePolicyJournal, opnsensePolicyJournalLimit, r)
}
func readOPNsensePolicy(j *nodeJournal) (opnsensePolicyRecord, error) {
	var r opnsensePolicyRecord
	found, err := j.readRecord(opnsensePolicyJournal, opnsensePolicyJournalLimit, &r)
	if err != nil || found && !r.valid() {
		return opnsensePolicyRecord{}, ErrJournal
	}
	return r, nil
}

func ApplyOPNsensePolicy(ctx context.Context, management opnsense.ManagementPath, authorize func(context.Context) (OPNsenseAssignment, error)) (OPNsenseInstallResult, error) {
	var empty OPNsenseInstallResult
	if ctx == nil || authorize == nil || os.Geteuid() != 0 {
		return empty, ErrOPNsenseNode
	}
	a, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	if a.Policy == nil || !compiler.ValidOPNsensePolicyPreparation(*a.Policy) {
		return empty, fmt.Errorf("%w: invalid policy preparation", ErrOPNsenseNode)
	}
	p := a.Permit
	if err := checkAuthorityPosition(a.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration); err != nil {
		return empty, errors.Join(ErrOPNsenseNode, err)
	}
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil || !time.Now().Before(expiry) {
		return empty, ErrOPNsenseDeadline
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return empty, err
	}
	j, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, err
	}
	defer j.close()
	var legacy opnsenseJournalRecord
	found, err := j.readRecord(opnsenseJournalName, opnsenseJournalLimit, &legacy)
	if err != nil || found && (!legacy.valid() || legacy.Phase != "restored") {
		return empty, ErrOPNsenseNode
	}
	old, err := readOPNsensePolicy(j)
	if err != nil {
		return empty, err
	}
	if old.Stage != nil && old.Phase != "restored" {
		return empty, fmt.Errorf("%w: the active policy belongs to a staged route", ErrOPNsenseNode)
	}
	verify := func() error {
		latest, err := authorize(ctx)
		if err != nil || !reflect.DeepEqual(a, latest) || !time.Now().Before(expiry) {
			return errors.Join(ErrOPNsenseNode, err)
		}
		return nil
	}
	sameAuthority := old.AuthorityID == "" && a.AuthorityID == "" || old.AuthorityID == a.AuthorityID
	if old.Phase == "verified" && sameAuthority && sameOPNsensePolicyTarget(old.Permit, p) {
		if !reflect.DeepEqual(old.Preparation, *a.Policy) {
			return empty, ErrOPNsenseNode
		}
		// A replayed version keeps the authorized local switch: the observation
		// merges the appliance's current enablement into the published program
		// instead of rewriting the initial position. The recorded digest follows
		// that observation, because a switch is evidence, not a new version.
		digest, err := opnsense.ObserveReplayPolicy(ctx, j.lock, *a.Policy, old.Selection)
		if err != nil {
			return empty, errors.Join(ErrOPNsenseNode, err)
		}
		if digest != old.Result.RulesDigest {
			old.Result.RulesDigest = digest
			if err := old.save(j); err != nil {
				return empty, err
			}
		}
		path, err := opnsense.ObserveManagementPath(ctx, management, a.DataDevices)
		if err != nil || path != old.Management {
			return empty, errors.Join(opnsense.ErrManagementPath, err)
		}
		if err := verify(); err != nil {
			return empty, err
		}
		if !reflect.DeepEqual(old.Permit, p) {
			// A renewed permit can attest the already verified target. It
			// must not replay the now-stale activation preparation.
			old.Permit = p
			old.Result.OperationID = p.OperationID
			old.Result.NodeFence = p.NodeFence
			if err := old.save(j); err != nil {
				return empty, err
			}
		}
		return *old.Result, nil
	}
	if old.Phase != "" && old.Phase != "restored" && old.Phase != "verified" {
		return empty, fmt.Errorf("%w: previous installation has not reached a recoverable state", ErrOPNsenseNode)
	}
	if err := requireOPNsenseWatch(j); err != nil {
		return empty, err
	}
	var installedDNS *domain.OPNsenseDNSPolicy
	if old.Phase == "verified" {
		installedDNS = old.Preparation.Program.DNS
	}
	var fresh domain.OPNsensePolicyPreparation
	if removal := a.Policy.Removal; removal != nil {
		if p.ExpectedCurrentRevision == 0 || old.Phase != "verified" {
			return empty, fmt.Errorf("%w: removal requires a verified previous installation", ErrOPNsenseNode)
		}
		if !reflect.DeepEqual(old.Preparation.Program, removal.Predecessor) {
			return empty, fmt.Errorf("%w: removal predecessor differs from the verified policy", ErrOPNsenseNode)
		}
		if old.Preparation.CandidateGroupDigest != a.Policy.GroupBeforeDigest {
			return empty, fmt.Errorf("%w: removal rule group differs from the verified group", ErrOPNsenseNode)
		}
		if _, err := opnsense.ObservePolicy(ctx, old.Preparation); err != nil {
			return empty, err
		}
		fresh, err = opnsense.PreparePolicyRemoval(ctx, a.Policy.Program, *removal)
	} else if a.Policy.DNS != nil {
		if !reflect.DeepEqual(installedDNS, a.Policy.DNS.Previous) {
			return empty, fmt.Errorf("%w: resolver predecessor differs from the verified policy", ErrOPNsenseNode)
		}
		fresh, err = opnsense.PreparePolicyDNS(ctx, a.Policy.Program, a.Policy.DNS.Previous)
	} else {
		if installedDNS != nil {
			return empty, fmt.Errorf("%w: DNS policy requires a resolver withdrawal", ErrOPNsenseNode)
		}
		fresh, err = opnsense.PreparePolicy(ctx, a.Policy.Program)
	}
	if err != nil {
		return empty, fmt.Errorf("%w: native policy recheck: %w", ErrOPNsenseNode, err)
	}
	expected := *a.Policy
	var dnsRetryBaseline string
	if expected.DNS != nil && fresh.DNS != nil && old.Phase == "restored" && p.ExpectedCurrentRevision == 0 &&
		sameOPNsensePolicyTarget(old.Permit, p) && reflect.DeepEqual(old.Preparation, expected) &&
		fresh.DNS.Native.BaselineSHA256 != expected.DNS.Native.BaselineSHA256 {
		// Recovery may have restarted DNS while restoring an identical
		// resolver configuration. For this same publication keep all
		// signed inputs pinned and update only the local process baseline.
		dns := *expected.DNS
		dnsRetryBaseline = fresh.DNS.Native.BaselineSHA256
		dns.Native.BaselineSHA256 = dnsRetryBaseline
		expected.DNS = &dns
	}
	if mismatch := opnsensePolicyPreparationMismatch(fresh, expected); mismatch != "" {
		return empty, fmt.Errorf("%w: native policy recheck changed %s", ErrOPNsenseNode, mismatch)
	}
	path, err := opnsense.ObserveManagementPath(ctx, management, a.DataDevices)
	if err != nil {
		return empty, err
	}
	now := time.Now().UTC()
	deadline := now.Add(90 * time.Second)
	if expiry.Before(deadline) {
		deadline = expiry
	}
	r := opnsensePolicyRecord{SchemaVersion: "switchyard.opnsense-policy-journal.v2", AuthorityID: a.AuthorityID, Phase: "protecting", Permit: p, Preparation: *a.Policy,
		Management: path, DNSRetryBaseline: dnsRetryBaseline, PreparedAt: now, Deadline: deadline}
	if p.ExpectedCurrentRevision != 0 {
		if !canAdvanceOPNsensePolicy(old, a) {
			return empty, fmt.Errorf("%w: permit does not advance the verified policy", ErrOPNsenseNode)
		}
		if old.Preparation.CandidateGroupDigest != r.Preparation.GroupBeforeDigest || old.Management != path {
			return empty, fmt.Errorf("%w: verified rule group or management path changed", ErrOPNsenseNode)
		}
		r.Previous = &old
	} else if !a.UnconfirmedInitial || old.Phase == "verified" {
		return empty, ErrOPNsenseNode
	}
	if err := r.save(j); err != nil {
		return empty, err
	}
	apply, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	err = opnsense.WritePolicy(apply, j.lock, r.nativePreparation(), true, verify)
	if err != nil {
		err = fmt.Errorf("protect ingress: %w", err)
	}
	if err == nil && !opnsense.TableOnlyUpdate(r.nativePreparation()) {
		// A members-only update keeps established connections: the table swap
		// removes only the states of prefixes that entered or left a table.
		if r.Preparation.Removal != nil {
			err = opnsense.WaitPolicyRemovalStates(apply, r.Preparation)
		} else {
			err = opnsense.KillPolicyStates(apply, r.Preparation.Program)
		}
	}
	if err == nil {
		r.Phase = "activating"
		err = r.save(j)
	}
	if err == nil {
		err = opnsense.WritePolicy(apply, j.lock, r.nativePreparation(), false, verify)
		if err != nil {
			err = fmt.Errorf("activate policy: %w", err)
		}
	}
	var digest string
	if err == nil {
		digest, err = opnsense.ObservePolicy(apply, r.Preparation)
	}
	if err == nil {
		var current string
		current, err = opnsense.ObserveManagementPath(apply, management, a.DataDevices)
		if err == nil && current != path {
			err = opnsense.ErrManagementPath
		}
	}
	if err == nil {
		err = verify()
	}
	if err == nil {
		err = errors.Join(apply.Err(), requireOPNsenseWatch(j))
	}
	if err == nil && !time.Now().Before(deadline) {
		err = ErrOPNsenseDeadline
	}
	if err == nil {
		result := OPNsenseInstallResult{ObservedAt: time.Now().UTC(), PlanHash: p.PlanHash, TargetRevision: p.TargetRevision, OperationID: p.OperationID, NodeFence: p.NodeFence, RulesDigest: digest, Management: path}
		r.Phase = "verified"
		r.Result = &result
		r.Previous = nil
		if err = r.save(j); err == nil {
			if r.AuthorityID != "" {
				if err := recordAuthorityPosition(r.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration); err != nil {
					return empty, err
				}
			}
			return result, nil
		}
	}
	recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer stop()
	return empty, errors.Join(err, restoreOPNsensePolicy(recovery, j, r))
}

func opnsensePolicyPreparationMismatch(actual, expected domain.OPNsensePolicyPreparation) string {
	switch {
	case actual.SchemaVersion != expected.SchemaVersion:
		return "preparation version"
	case !reflect.DeepEqual(actual.Program, expected.Program):
		return "policy program"
	case !reflect.DeepEqual(actual.Removal, expected.Removal):
		return "removal predecessor or anchor"
	case !reflect.DeepEqual(actual.WithdrawFrom, expected.WithdrawFrom) || actual.TransitionGroupDigest != expected.TransitionGroupDigest:
		return "withdrawal predecessor or transition group"
	case !reflect.DeepEqual(actual.DNS, expected.DNS):
		return "DNS resolver transition"
	case !reflect.DeepEqual(actual.MeshLocal, expected.MeshLocal) || !reflect.DeepEqual(actual.StagedLocal, expected.StagedLocal):
		return "local policy predecessor"
	case !reflect.DeepEqual(actual.ContinuationProtection, expected.ContinuationProtection):
		return "scoped PF continuation protection"
	case !slices.Equal(actual.OriginalRows, expected.OriginalRows) || actual.GroupBeforeDigest != expected.GroupBeforeDigest:
		return "original OPNsense rule group"
	case actual.CandidateGroupDigest != expected.CandidateGroupDigest || actual.ProtectionGroupDigest != expected.ProtectionGroupDigest:
		return "prepared OPNsense rule group"
	case actual.ExternalModelDigest != expected.ExternalModelDigest || actual.NativeUnmanagedDigest != expected.NativeUnmanagedDigest:
		return "external OPNsense rules"
	case !expected.SameNativeBaseline(actual) || actual.NativeCandidateDigest != expected.NativeCandidateDigest:
		return "active or rendered PF rules"
	case actual.PathDigest != expected.PathDigest:
		return "observed paths"
	}
	return ""
}

// RecordOPNsenseSelection stores the position this node authorized for each
// group, so a same-version replay adopts the operator's switch instead of
// rewriting the published initial position.
func RecordOPNsenseSelection(positions map[string]domain.SelectorPosition) error {
	if len(positions) == 0 {
		return nil
	}
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return err
	}
	defer journal.close()
	old, err := readOPNsensePolicy(journal)
	if err != nil {
		return err
	}
	selection := make(map[string]domain.SelectorPosition, len(old.Selection)+len(positions))
	maps.Copy(selection, old.Selection)
	maps.Copy(selection, positions)
	return recordOPNsenseSelection(journal, old, selection)
}

func recordOPNsenseSelection(journal *nodeJournal, old opnsensePolicyRecord, positions map[string]domain.SelectorPosition) error {
	if old.Phase != "verified" || len(old.Preparation.Program.Rules) == 0 {
		return ErrOPNsenseNode
	}
	old.Selection = positions
	return old.save(journal)
}

// SwitchOPNsenseSelection changes one candidate of the current verified
// policy and records the authorization under the same lock used by replay.
func SwitchOPNsenseSelection(ctx context.Context, planHash, group string, position domain.SelectorPosition) error {
	if ctx == nil || os.Geteuid() != 0 {
		return ErrOPNsenseNode
	}
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return err
	}
	defer journal.close()
	return switchOPNsenseSelection(ctx, journal, planHash, group, position, opnsense.SetPolicySelector)
}

func switchOPNsenseSelection(ctx context.Context, journal *nodeJournal, planHash, group string, position domain.SelectorPosition,
	selectNative func(context.Context, *os.File, domain.OPNsensePolicyPreparation, map[string]domain.SelectorPosition, string, domain.SelectorPosition) (domain.OPNsensePolicyProgram, error),
) error {
	old, err := readOPNsensePolicy(journal)
	if err != nil || old.Phase != "verified" || old.Stage != nil || !validJournalDigest(planHash) || old.Permit.PlanHash != planHash {
		return errors.Join(ErrOPNsenseNode, err)
	}
	selector, ok := compiler.SelectorGroupOfOPNsense(old.Preparation.Program, group)
	if !ok || len(selector.Candidates) < 2 {
		return ErrOPNsenseNode
	}
	if _, ok := selector.CandidateOf(position); !ok {
		return ErrOPNsenseNode
	}
	prior, selected := old.Selection[group]
	if !selected {
		prior = selector.Initial
	}
	if _, err := selectNative(ctx, journal.lock, old.Preparation, old.Selection, group, position); err != nil {
		return err
	}
	selection := make(map[string]domain.SelectorPosition, len(old.Selection)+1)
	maps.Copy(selection, old.Selection)
	selection[group] = position
	if err := recordOPNsenseSelection(journal, old, selection); err != nil {
		_, revertErr := selectNative(ctx, journal.lock, old.Preparation, selection, group, prior)
		return errors.Join(err, revertErr)
	}
	return nil
}

func canAdvanceOPNsensePolicy(old opnsensePolicyRecord, next OPNsenseAssignment) bool {
	p := next.Permit
	if checkAuthorityPosition(next.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration) != nil {
		return false
	}
	sameAuthority := old.Permit.AuthorityEpoch == p.AuthorityEpoch && old.Permit.AuthorityGeneration == p.AuthorityGeneration &&
		(old.AuthorityID == "" && next.AuthorityID == "" || old.AuthorityID == next.AuthorityID)
	handover := authorityHandover(next.AuthorityID, old.AuthorityID, p.AuthorityEpoch, p.AuthorityGeneration)
	return old.Phase == "verified" && old.Permit.TargetRevision == p.ExpectedCurrentRevision &&
		old.Permit.ReleaseResourceID == p.ReleaseResourceID && old.Permit.NodeFence < p.NodeFence &&
		(sameAuthority || handover)
}

func sameOPNsensePolicyTarget(previous, next domain.OPNsensePlanPermit) bool {
	if previous.NodeFence > next.NodeFence {
		return false
	}
	if previous.NodeFence == next.NodeFence {
		return reflect.DeepEqual(previous, next)
	}
	previous.NodeFence = next.NodeFence
	previous.OperationID = next.OperationID
	previous.ExpiresAt = next.ExpiresAt
	return reflect.DeepEqual(previous, next)
}
func restoreOPNsensePolicy(ctx context.Context, j *nodeJournal, r opnsensePolicyRecord) error {
	if r.Stage != nil && compiler.OPNsensePolicyWithdrawsMesh(r.Preparation) {
		// Downstream nodes may already have removed this path. Never
		// restore its old route-to passes after the hold was authorized.
		if _, err := opnsense.ObserveMeshPolicyTransition(ctx, r.Preparation); err != nil {
			if err := opnsense.ProtectMeshPolicyTransition(ctx, j.lock, r.Preparation, ctx.Err); err != nil {
				return err
			}
		}
		r.Phase, r.Result = "protecting", nil
		r.Stage = &opnsensePolicyStage{Protection: r.Stage.Protection}
		r.Permit = opnsenseStagedPolicyPermit(r.Stage.Protection, r.Preparation)
		return r.save(j)
	}
	r.Phase = "restoring"
	r.Result = nil
	if r.Stage != nil {
		r.Stage = &opnsensePolicyStage{Protection: r.Stage.Protection}
		r.Permit = opnsenseStagedPolicyPermit(r.Stage.Protection, r.Preparation)
	}
	if err := r.save(j); err != nil {
		return err
	}
	if err := opnsense.RestorePolicy(ctx, j.lock, r.nativePreparation()); err != nil {
		recordExternalConflict()
		r.Phase = "conflict"
		return errors.Join(err, r.save(j))
	}
	if r.Previous != nil {
		return r.Previous.save(j)
	}
	r.Phase = "restored"
	return r.save(j)
}
