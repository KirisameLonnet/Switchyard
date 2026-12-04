//go:build freebsd

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

type OPNsenseGuardChangeAuthorizer func(context.Context, domain.SignedRouteStageReceipt, *domain.RouteStageGuardChange) (domain.RouteStageGuardChange, []byte, error)

type opnsenseGuardIntent struct {
	Change     domain.RouteStageGuardChange `json:"change"`
	Projection []byte                       `json:"projection"`
	Before     opnsense.RouteGuardReadback  `json:"before"`
}

type opnsenseGuardResult struct {
	Native     opnsense.RouteGuardReadback `json:"native"`
	ObservedAt string                      `json:"observedAt"`
}

type opnsenseGuardRecord struct {
	Intent          opnsenseGuardIntent  `json:"intent"`
	Signature       string               `json:"signature"`
	Result          *opnsenseGuardResult `json:"result,omitempty"`
	ResultSignature string               `json:"resultSignature,omitempty"`
}

func opnsenseGuardFile(permit domain.RouteStagePermit) string {
	return routeStageJournalFile("route-guard-change-", permit.Target.StepID, permit.Assignment.Fence)
}

func (r opnsenseGuardRecord) resultPayload() ([]byte, error) {
	return json.Marshal(struct {
		IntentSignature string               `json:"intentSignature"`
		Result          *opnsenseGuardResult `json:"result"`
	}{r.Signature, r.Result})
}

func validOPNsenseGuardReadback(r opnsense.RouteGuardReadback) bool {
	return validJournalDigest(r.ModelDigest) && validJournalDigest(r.PFDigest) && validJournalDigest(r.UnmanagedDigest)
}

func readOPNsenseGuardActivation(journal *nodeJournal, permit domain.RouteStagePermit, key ed25519.PrivateKey) (opnsenseStageActivation, opnsenseJournalRecord, error) {
	var native opnsenseJournalRecord
	stage, found, err := readOPNsenseStageActivation(journal, opnsenseActivationStageFile(permit.Target.StepID, permit.Assignment.Fence))
	if err != nil || !found || stage.Proof == nil || !stage.Permit.Equal(permit) || len(key) != ed25519.PrivateKeySize ||
		stage.SignerPublicKey != base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) {
		return stage, native, errors.Join(ErrJournal, err)
	}
	found, err = journal.readRecord(opnsenseJournalName, opnsenseJournalLimit, &native)
	if err != nil || !found || !native.valid() || native.Phase != "verified" || native.Recovery == nil || native.StageStepID != permit.Target.StepID {
		return stage, native, errors.Join(ErrJournal, err)
	}
	digest, err := digestOPNsenseStageValue(native)
	if err != nil || digest != stage.NativeDigest {
		return stage, native, ErrJournal
	}
	return stage, native, nil
}

func opnsenseGuardAssignment(stage opnsenseStageActivation, native opnsenseJournalRecord, projection []byte) (OPNsenseAssignment, error) {
	at, err := time.Parse(time.RFC3339Nano, stage.Proof.Receipt.ObservedAt)
	if err != nil {
		return OPNsenseAssignment{}, ErrJournal
	}
	artifact, _, err := compiler.VerifyAssignedStagedRoutePermit(projection, stage.Permit, at)
	if err != nil {
		return OPNsenseAssignment{}, err
	}
	assignment, err := opnsenseStageAssignment(stage.Permit, artifact.OPNsense)
	if err != nil || !reflect.DeepEqual(assignment.Permit, native.Permit) || !reflect.DeepEqual(assignment.Rules, native.Recovery.Rules) ||
		!reflect.DeepEqual(assignment.Ingress, native.Recovery.Ingress) || !reflect.DeepEqual(assignment.ReturnRoutes, native.Recovery.ReturnRoutes) {
		return OPNsenseAssignment{}, ErrJournal
	}
	return assignment, nil
}

func readOPNsenseGuardChange(journal *nodeJournal, stage opnsenseStageActivation, native opnsenseJournalRecord, key ed25519.PrivateKey) (opnsenseGuardRecord, bool, error) {
	var record, empty opnsenseGuardRecord
	found, err := journal.readRecord(opnsenseGuardFile(stage.Permit), routeStageJournalLimit, &record)
	if err != nil || !found {
		return empty, found, err
	}
	raw, err := json.Marshal(record.Intent)
	sig, decodeErr := base64.RawURLEncoding.Strict().DecodeString(record.Signature)
	_, assignmentErr := opnsenseGuardAssignment(stage, native, record.Intent.Projection)
	if err != nil || decodeErr != nil || assignmentErr != nil || !record.Intent.Change.Valid() || !record.Intent.Change.Matches(*stage.Proof) ||
		!validOPNsenseGuardReadback(record.Intent.Before) || record.Intent.Before.Protected != (record.Intent.Change.Action == "resume") ||
		!ed25519.Verify(key.Public().(ed25519.PublicKey), raw, sig) {
		return empty, false, ErrJournal
	}
	if record.Result != nil {
		raw, err = record.resultPayload()
		sig, decodeErr = base64.RawURLEncoding.Strict().DecodeString(record.ResultSignature)
		at, atErr := time.Parse(time.RFC3339Nano, record.Result.ObservedAt)
		result := record.Result.Native
		if err != nil || decodeErr != nil || atErr != nil || at.IsZero() || !validOPNsenseGuardReadback(result) ||
			result.Protected != (record.Intent.Change.Action == "protect") || result.UnmanagedDigest != record.Intent.Before.UnmanagedDigest ||
			result.ModelDigest != record.Intent.Before.ModelDigest || !ed25519.Verify(key.Public().(ed25519.PublicKey), raw, sig) {
			return empty, false, ErrJournal
		}
	} else if record.ResultSignature != "" {
		return empty, false, ErrJournal
	}
	return record, true, nil
}

func finishOPNsenseGuardChange(journal *nodeJournal, permit domain.RouteStagePermit, record *opnsenseGuardRecord, native opnsense.RouteGuardReadback, key ed25519.PrivateKey) error {
	if record.Result != nil || native.Protected != (record.Intent.Change.Action == "protect") ||
		native.ModelDigest != record.Intent.Before.ModelDigest || native.UnmanagedDigest != record.Intent.Before.UnmanagedDigest {
		return ErrOPNsenseNode
	}
	record.Result = &opnsenseGuardResult{native, time.Now().UTC().Format(time.RFC3339Nano)}
	raw, err := record.resultPayload()
	if err != nil {
		return err
	}
	record.ResultSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))
	return journal.writeRecord(opnsenseGuardFile(permit), routeStageJournalLimit, *record)
}

// ChangeOPNsenseRouteGuard preserves the original installation and serializes
// a separately fenced enable-bit transaction with installation and recovery.
// A committed native result can be signed after a process restart; any new
// model or PF write requires current controller authorization.
func ChangeOPNsenseRouteGuard(ctx context.Context, management opnsense.ManagementPath, permit domain.RouteStagePermit,
	key ed25519.PrivateKey, action string, authorize OPNsenseGuardChangeAuthorizer,
) (string, error) {
	if ctx == nil || authorize == nil || !validOPNsenseStageActivation(permit) || len(key) != ed25519.PrivateKeySize || action != "protect" && action != "resume" {
		return "", domain.ErrRouteStagePermit
	}
	journal, err := openRouteNodeJournal(opnsense.GatewayJournalDirectory, permit.Assignment, key)
	if err != nil {
		return "", err
	}
	defer journal.close()
	policy, err := readOPNsensePolicy(journal)
	if err != nil {
		return "", err
	}
	if policy.Stage != nil && policy.Stage.Activation != nil && policy.Stage.Activation.Receipt.Permit.Target == permit.Target {
		return changePreparedPFGuard(ctx, journal, policy, management, permit, key, action, authorize)
	}
	stage, native, err := readOPNsenseGuardActivation(journal, permit, key)
	if err != nil {
		return "", err
	}
	previous, exists, err := readOPNsenseGuardChange(journal, stage, native, key)
	if err != nil {
		return "", err
	}
	if exists {
		assignment, err := opnsenseGuardAssignment(stage, native, previous.Intent.Projection)
		if err != nil {
			return "", err
		}
		held := previous.Intent.Change.Action == "protect"
		observed, readErr := opnsense.ObserveRouteGuard(ctx, assignment.Rules, assignment.Ingress, held)
		if previous.Result == nil && readErr == nil && observed.ModelDigest == previous.Intent.Before.ModelDigest && observed.UnmanagedDigest == previous.Intent.Before.UnmanagedDigest {
			if held {
				if err := opnsense.ClearGuardedStates(ctx, journal.lock, assignment.Rules, assignment.Ingress); err != nil {
					return "", err
				}
			}
			if err := finishOPNsenseGuardChange(journal, permit, &previous, observed, key); err != nil {
				return "", err
			}
		}
		if previous.Result != nil && previous.Intent.Change.Action == action {
			if readErr != nil || observed != previous.Result.Native {
				return "", errors.Join(ErrOPNsenseNode, readErr)
			}
			if held {
				return "dependency-held", nil
			}
			return "resumed", nil
		}
	}
	change, projection, err := authorize(ctx, *stage.Proof, nil)
	if err != nil {
		return "", err
	}
	if !change.ValidAt(time.Now()) || !change.Matches(*stage.Proof) || change.Action != action {
		return "", domain.ErrRouteStagePermit
	}
	assignment, err := opnsenseGuardAssignment(stage, native, projection)
	if err != nil {
		return "", err
	}
	verify := func() error {
		current, raw, err := authorize(ctx, *stage.Proof, &change)
		if err != nil || current != change || !bytes.Equal(raw, projection) || !change.ValidAt(time.Now()) {
			return errors.Join(domain.ErrRouteStagePermit, err)
		}
		return nil
	}
	var record opnsenseGuardRecord
	if exists && previous.Intent.Change.Fence >= change.Fence {
		if previous.Intent.Change != change || !bytes.Equal(previous.Intent.Projection, projection) {
			return "", domain.ErrRouteStagePermit
		}
		record = previous
	} else {
		var before opnsense.RouteGuardReadback
		if exists {
			if previous.Result == nil {
				if previous.Intent.Change.Action != action {
					return "", ErrOPNsenseNode
				}
				before = previous.Intent.Before
			} else {
				before = previous.Result.Native
			}
		} else {
			if action == "resume" {
				return "", domain.ErrRouteStagePermit
			}
			before, err = opnsense.ObserveRouteGuard(ctx, assignment.Rules, assignment.Ingress, false)
			if err != nil || before.PFDigest != native.Result.RulesDigest {
				return "", errors.Join(ErrOPNsenseNode, err)
			}
		}
		if before.Protected != (action == "resume") {
			return "", domain.ErrRouteStagePermit
		}
		record.Intent = opnsenseGuardIntent{change, projection, before}
		raw, err := json.Marshal(record.Intent)
		if err != nil {
			return "", err
		}
		record.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))
		if err := journal.writeRecord(opnsenseGuardFile(permit), routeStageJournalLimit, record); err != nil {
			return "", err
		}
	}
	target := action == "protect"
	state, err := opnsense.ObserveRouteGuardTransition(ctx, assignment.Rules, assignment.Ingress)
	if err != nil || state.Native.UnmanagedDigest != record.Intent.Before.UnmanagedDigest || state.Native.ModelDigest != record.Intent.Before.ModelDigest ||
		state.Native.Protected != target && state.Native != record.Intent.Before {
		return "", errors.Join(ErrOPNsenseNode, err)
	}
	if state.ModelProtected != target || state.Native.Protected != target {
		if record.Result != nil {
			return "", ErrOPNsenseNode
		}
		path, err := opnsense.ObserveManagementPath(ctx, management, assignment.DataDevices)
		if err != nil || path != native.Path {
			return "", opnsense.ErrManagementPath
		}
		if !target {
			if err := opnsense.CheckGatewayPaths(ctx, assignment.Rules, true, assignment.ReturnRoutes); err != nil {
				return "", err
			}
		}
		if err := opnsense.CheckGatewayMutationSupport(ctx); err != nil {
			return "", err
		}
		if err := verify(); err != nil {
			return "", err
		}
		if state.ModelProtected != target {
			if err := opnsense.SetRouteGuard(ctx, journal.lock, assignment.Rules, target); err != nil {
				return "", err
			}
		}
		if err := verify(); err != nil {
			return "", err
		}
		if err := opnsense.ReloadGatewayPF(ctx, journal.lock); err != nil {
			return "", err
		}
	}
	if target {
		if err := opnsense.ClearGuardedStates(ctx, journal.lock, assignment.Rules, assignment.Ingress); err != nil {
			return "", err
		}
	}
	observed, err := opnsense.ObserveRouteGuard(ctx, assignment.Rules, assignment.Ingress, target)
	if err != nil {
		return "", err
	}
	if !target {
		if err := opnsense.CheckGatewayPaths(ctx, assignment.Rules, true, assignment.ReturnRoutes); err != nil {
			return "", err
		}
	}
	if err := verify(); err != nil {
		return "", err
	}
	if err := finishOPNsenseGuardChange(journal, permit, &record, observed, key); err != nil {
		return "", err
	}
	if target {
		return "dependency-held", nil
	}
	return "resumed", nil
}
