package etcd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrDevicePolicyTargetOccupied = errors.New("the node or deployment resource already owns native policy state")

type DevicePolicyTargetAuthorizer interface {
	AuthorizeCommit(context.Context, string, string, string) (controller.CommitAuthorization, error)
	AuthorizeTenantManage(context.Context, string, string) (controller.CommitAuthorization, error)
}

type devicePolicyTargetJob struct {
	Challenge domain.DevicePolicyTargetChallenge `json:"challenge"`
	Actor     string                             `json:"actor"`
	Operation string                             `json:"operation"`
	Fence     domain.AuthFencePreconditions      `json:"fence"`
}

type DevicePolicyTargetRegistrationView struct {
	ID, State, FailureCode, FailureSummary string
	ExpiresAt                              time.Time
}

func devicePolicyTargetJobPrefix(keys commitKeys) string {
	return keys.current + "-device-policy-registration/"
}
func devicePolicyTargetSealKey(keys commitKeys) string { return keys.current + "-device-policy-target" }
func devicePolicyTargetNodeKey(root string, scope domain.NodeRecoveryScope) string {
	return devicePolicyTargetNodesPrefix(root, scope.TenantID) + component(scope.NodeID) + "/" + component(scope.NamespaceID)
}

func devicePolicyTargetNodesPrefix(root, tenant string) string {
	return root + "/tenants/" + component(tenant) + "/device-policy-targets/"
}

func validDeviceTargetRegistration(r controller.AtomicCommit, scope domain.NodeRecoveryScope) bool {
	return validPolicyPreparationScope(r) && r.TenantID == scope.TenantID && sandboxNodeID(scope.NodeID) && sandboxNodeID(scope.NamespaceID) &&
		r.ExpectedRevision == 0 && len(r.Content) == 0 && !domain.IsManagedPolicyPackageID(r.ResourceID)
}

func authorizeDevicePolicyTarget(ctx context.Context, r controller.AtomicCommit, authorizer DevicePolicyTargetAuthorizer) error {
	if authorizer == nil {
		return controller.ErrInvalidRequest
	}
	if err := useDevicePolicyGrant(ctx, authorizer.AuthorizeCommit, r, r.ResourceID, controller.CommitIntentOperation); err != nil {
		return err
	}
	use := func(ctx context.Context, actor, tenant, _ string) (controller.CommitAuthorization, error) {
		return authorizer.AuthorizeTenantManage(ctx, actor, tenant)
	}
	return useDevicePolicyGrant(ctx, use, r, r.TenantID, domain.AuthOperationTenantManage)
}

func targetJobRequest(j devicePolicyTargetJob) controller.AtomicCommit {
	return controller.AtomicCommit{TenantID: j.Challenge.Scope.TenantID, ResourceID: j.Challenge.ResourceID, ActorID: j.Actor, AuthorizationFence: j.Fence}
}

func readDeviceTargetRecord[T any](row *mvccpb.KeyValue, limit int) (T, bool) {
	var out T
	if !durableAuthRecord(row, limit) || !immutableKV(row) || !validJSONUnicode(row.Value) || json.Unmarshal(row.Value, &out) != nil {
		return out, false
	}
	canonical, err := json.Marshal(out)
	return out, err == nil && bytes.Equal(canonical, row.Value)
}

func decodeDeviceTargetJob(row *mvccpb.KeyValue, scope domain.NodeRecoveryScope, resource, id string) (devicePolicyTargetJob, bool) {
	j, ok := readDeviceTargetRecord[devicePolicyTargetJob](row, 8<<10)
	return j, ok && j.Challenge.Valid() && j.Challenge.Scope == scope && j.Challenge.ResourceID == resource && j.Challenge.ID == id &&
		sandboxNodeID(j.Operation) && validDeviceTargetRegistration(targetJobRequest(j), scope)
}

// StartDevicePolicyTargetRegistration requests a node-local read-only
// assessment. It takes identities only. Compiler inputs never come from
// a tenant browser or from the requester of a native publication.
func (s *Store) StartDevicePolicyTargetRegistration(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope, operation string, grants DevicePolicyTargetAuthorizer) (DevicePolicyTargetRegistrationView, error) {
	var empty DevicePolicyTargetRegistrationView
	if s == nil || s.writer == nil || ctx == nil || !validDeviceTargetRegistration(r, scope) || !sandboxNodeID(operation) {
		return empty, controller.ErrInvalidRequest
	}
	if err := authorizeDevicePolicyTarget(ctx, r, grants); err != nil {
		return empty, err
	}
	admission, issuerPins, err := s.admitPolicyPreparation(ctx, scope, "", true)
	if err != nil {
		return empty, err
	}
	keys := keysFor(s.root, r, 0, "")
	prefix := devicePolicyTargetJobPrefix(keys)
	opKey := prefix + "operations/" + encodeKeyParts(r.ActorID, operation)
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, []clientv3.Op{clientv3.OpGet(opKey), clientv3.OpGet(prefix + "current")})
	if err != nil {
		return empty, err
	}
	index, head := oneWorkListRow(rows[0]), oneWorkListRow(rows[1])
	if index != nil {
		return s.GetDevicePolicyTargetRegistration(ctx, r, scope, string(index.Value), grants)
	}
	if head != nil {
		j, prior, _, _, err := s.lookupDeviceTargetJob(ctx, r, scope, string(head.Value))
		if err != nil {
			return empty, err
		}
		sameAdmission := j.Challenge.Admission == nil && admission == nil ||
			j.Challenge.Admission != nil && admission != nil && *j.Challenge.Admission == *admission
		if sameAdmission && j.Fence == r.AuthorizationFence && j.Challenge.LiveAt(time.Now()) && prior == nil {
			return empty, ErrPreparationBusy
		}
	}
	guards, err := s.pinUnusedDevicePolicyTarget(ctx, r, scope)
	if err != nil {
		return empty, err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	id := hex.EncodeToString(nonce[:])
	now := time.Now().UTC()
	challenge := domain.DevicePolicyTargetChallenge{ID: id, Scope: scope, ResourceID: r.ResourceID, Authority: s.IdentityAuthority(), IssuedAt: now,
		ExpiresAt: now.Add(domain.DevicePolicyTargetChallengeLifetime), Admission: admission}
	if !challenge.Valid() {
		return empty, controller.ErrInvalidRequest
	}
	jobKey := prefix + "jobs/" + id
	record, _ := json.Marshal(devicePolicyTargetJob{Challenge: challenge, Operation: operation, Actor: r.ActorID, Fence: r.AuthorizationFence})
	guards = append(guards, s.authConditions(keys, r.AuthorizationFence)...)
	guards = append(guards, issuerPins...)
	guards = append(guards, recordCondition(opKey, nil), recordCondition(jobKey, nil), recordCondition(prefix+"current", head))
	written, err := s.txn(ctx).If(guards...).Then(clientv3.OpPut(opKey, id), clientv3.OpPut(jobKey, string(record)), clientv3.OpPut(prefix+"current", id)).Commit()
	if err != nil || !written.Succeeded {
		return empty, controller.ErrOutcomeUnknown
	}
	return DevicePolicyTargetRegistrationView{ID: id, State: "pending", ExpiresAt: challenge.ExpiresAt}, nil
}

func (s *Store) GetDevicePolicyTargetRegistration(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope, id string, grants DevicePolicyTargetAuthorizer) (DevicePolicyTargetRegistrationView, error) {
	if s == nil || s.writer == nil || ctx == nil || !validDeviceTargetRegistration(r, scope) || !validDigest(id) {
		return DevicePolicyTargetRegistrationView{}, controller.ErrInvalidRequest
	}
	if err := authorizeDevicePolicyTarget(ctx, r, grants); err != nil {
		return DevicePolicyTargetRegistrationView{}, err
	}
	j, prior, _, pins, err := s.lookupDeviceTargetJob(ctx, r, scope, id)
	if err != nil {
		return DevicePolicyTargetRegistrationView{}, err
	}
	if j.Actor != r.ActorID {
		return DevicePolicyTargetRegistrationView{}, ErrPreparationNotFound
	}
	view := DevicePolicyTargetRegistrationView{ID: id, State: "pending", ExpiresAt: j.Challenge.ExpiresAt}
	signer, issuerPins, err := s.policyPreparationSigner(ctx, scope, j.Challenge.Admission, "")
	if errors.Is(err, domain.ErrNodeEnrollmentDenied) && j.Challenge.Admission != nil {
		view.State = "expired"
		return view, nil
	}
	if err != nil {
		return DevicePolicyTargetRegistrationView{}, err
	}
	pins = append(pins, issuerPins...)
	keys := keysFor(s.root, r, 0, "")
	if prior == nil {
		if j.Fence != r.AuthorizationFence || !j.Challenge.LiveAt(time.Now()) {
			view.State = "expired"
		}
		_, err := s.readAuthorizedWorkRanges(ctx, r, keys, pins, nil)
		return view, err
	}
	proof, valid := readDeviceTargetRecord[domain.SignedDevicePolicyTargetResult](prior, domain.DevicePolicyTargetProofLimit)
	if !valid || !proof.Verify(j.Challenge, signer) {
		return DevicePolicyTargetRegistrationView{}, controller.ErrOutcomeUnknown
	}
	if proof.Result.FailureCode != "" {
		view.State, view.FailureCode, view.FailureSummary = "rejected", proof.Result.FailureCode, proof.Result.FailureSummary
		_, err := s.readAuthorizedWorkRanges(ctx, r, keys, pins, nil)
		return view, err
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, pins, []clientv3.Op{
		clientv3.OpGet(devicePolicyTargetNodeKey(s.root, scope)), clientv3.OpGet(devicePolicyTargetSealKey(keys)),
		clientv3.OpGet(inputGenerationKey(inputsKey(keys), 1)),
	})
	if err != nil {
		return DevicePolicyTargetRegistrationView{}, err
	}
	owner, seal, input := oneWorkListRow(rows[0]), oneWorkListRow(rows[1]), oneWorkListRow(rows[2])
	record, valid := decodeDevicePolicyTargetOwner(owner, scope)
	if !valid || record.ResourceID != r.ResourceID || !sameDurableAssignment(owner, seal) || !immutableKV(input) ||
		prior.ModRevision != owner.ModRevision || prior.ModRevision != input.ModRevision ||
		record.ProofDigest != digestBytes(prior.Value) || record.InputDigest != digestBytes(input.Value) {
		return DevicePolicyTargetRegistrationView{}, controller.ErrOutcomeUnknown
	}
	view.State = "registered"
	return view, nil
}

func (s *Store) lookupDeviceTargetJob(ctx context.Context, r controller.AtomicCommit, scope domain.NodeRecoveryScope, id string) (devicePolicyTargetJob, *mvccpb.KeyValue, *mvccpb.KeyValue, []clientv3.Cmp, error) {
	var empty devicePolicyTargetJob
	keys := keysFor(s.root, r, 0, "")
	prefix := devicePolicyTargetJobPrefix(keys)
	jobKey, resultKey := prefix+"jobs/"+id, prefix+"results/"+id
	if !validDigest(id) {
		return empty, nil, nil, nil, controller.ErrOutcomeUnknown
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, []clientv3.Op{clientv3.OpGet(jobKey), clientv3.OpGet(resultKey)})
	if err != nil {
		return empty, nil, nil, nil, err
	}
	job, result := oneWorkListRow(rows[0]), oneWorkListRow(rows[1])
	record, ok := decodeDeviceTargetJob(job, scope, r.ResourceID, id)
	if !ok {
		return empty, nil, nil, nil, ErrPreparationNotFound
	}
	return record, result, job, []clientv3.Cmp{recordCondition(jobKey, job), recordCondition(resultKey, result)}, nil
}

// PollDevicePolicyTargetRegistration is node-only. The service must derive
// scope from an already validated node mTLS peer, never request fields.
func (s *Store) PollDevicePolicyTargetRegistration(ctx context.Context, scope domain.NodeRecoveryScope, resource string) (*domain.DevicePolicyTargetChallenge, error) {
	return s.pollDevicePolicyTargetRegistration(ctx, scope, resource, "")
}

func (s *Store) PollEnrolledDevicePolicyTargetRegistration(ctx context.Context, scope domain.NodeRecoveryScope, resource, certificate string) (*domain.DevicePolicyTargetChallenge, error) {
	if !validDigest(certificate) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	return s.pollDevicePolicyTargetRegistration(ctx, scope, resource, certificate)
}

func (s *Store) pollDevicePolicyTargetRegistration(ctx context.Context, scope domain.NodeRecoveryScope, resource, certificate string) (*domain.DevicePolicyTargetChallenge, error) {
	if s == nil || s.writer == nil || ctx == nil || !sandboxNodeID(scope.TenantID) || !sandboxNodeID(scope.NodeID) ||
		!sandboxNodeID(scope.NamespaceID) || !domain.ValidPolicyPackageScope(scope.TenantID, resource) {
		return nil, controller.ErrInvalidRequest
	}
	r := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}
	keys := keysFor(s.root, r, 0, "")
	prefix := devicePolicyTargetJobPrefix(keys)
	head, err := s.txn(ctx).Then(clientv3.OpGet(prefix + "current")).Commit()
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	pointer, err := transactionReads(head.Responses, 1)
	if err != nil || pointer[0] == nil {
		return nil, err
	}
	id := string(pointer[0].Value)
	j, prior, err := s.readDeviceTargetForNode(ctx, scope, resource, id)
	if err != nil {
		return nil, err
	}
	if prior != nil || !j.Challenge.LiveAt(time.Now()) {
		return nil, nil
	}
	_, issuerPins, err := s.admitPolicyPreparationRPC(ctx, scope, j.Challenge.Admission, certificate)
	if err != nil {
		return nil, err
	}
	request := targetJobRequest(j)
	_, _, _, pins, err := s.lookupDeviceTargetJob(ctx, request, scope, id)
	if err != nil {
		return nil, err
	}
	pins = append(pins, issuerPins...)
	pins = append(pins, recordCondition(prefix+"current", pointer[0]), recordCondition(prefix+"results/"+id, nil))
	if _, err := s.readAuthorizedWorkRanges(ctx, request, keys, pins, nil); err != nil {
		return nil, err
	}
	return &j.Challenge, nil
}

func (s *Store) readDeviceTargetForNode(ctx context.Context, scope domain.NodeRecoveryScope, resource, id string) (devicePolicyTargetJob, *mvccpb.KeyValue, error) {
	var empty devicePolicyTargetJob
	if !validDigest(id) {
		return empty, nil, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}, 0, "")
	prefix := devicePolicyTargetJobPrefix(keys)
	result, err := s.txn(ctx).Then(clientv3.OpGet(prefix+"jobs/"+id), clientv3.OpGet(prefix+"results/"+id)).Commit()
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(result.Responses, 2)
	if err != nil {
		return empty, nil, err
	}
	j, ok := decodeDeviceTargetJob(rows[0], scope, resource, id)
	if !ok || j.Challenge.Authority != s.IdentityAuthority() {
		return empty, nil, ErrPreparationNotFound
	}
	if _, _, _, _, err := s.lookupDeviceTargetJob(ctx, targetJobRequest(j), scope, id); err != nil {
		return empty, nil, err
	}
	return j, rows[1], nil
}

// ReportDevicePolicyTargetRegistration verifies the exact mTLS scope and a
// signed result from its active preparation signer. A successful first
// registration stores only generation 1 compiler facts and ownership.
func (s *Store) ReportDevicePolicyTargetRegistration(ctx context.Context, scope domain.NodeRecoveryScope, proof domain.SignedDevicePolicyTargetResult) error {
	return s.reportDevicePolicyTargetRegistration(ctx, scope, proof, "")
}

func (s *Store) ReportEnrolledDevicePolicyTargetRegistration(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, proof domain.SignedDevicePolicyTargetResult) error {
	if !validDigest(certificate) {
		return domain.ErrNodeEnrollmentDenied
	}
	return s.reportDevicePolicyTargetRegistration(ctx, scope, proof, certificate)
}

func (s *Store) reportDevicePolicyTargetRegistration(ctx context.Context, scope domain.NodeRecoveryScope, proof domain.SignedDevicePolicyTargetResult, certificate string) error {
	report := proof.Result
	ticket := report.Challenge
	if s == nil || s.writer == nil || ctx == nil || !ticket.Valid() || ticket.Scope != scope || ticket.Authority != s.IdentityAuthority() {
		return domain.ErrDevicePolicyTargetProof
	}
	j, prior, err := s.readDeviceTargetForNode(ctx, scope, ticket.ResourceID, ticket.ID)
	if err != nil {
		return err
	}
	signer, issuerPins, err := s.admitPolicyPreparationRPC(ctx, scope, j.Challenge.Admission, certificate)
	if err != nil {
		return err
	}
	if !proof.Verify(j.Challenge, signer) {
		return domain.ErrDevicePolicyTargetProof
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > domain.DevicePolicyTargetProofLimit {
		return domain.ErrDevicePolicyTargetProof
	}
	if prior != nil {
		if immutableKV(prior) && bytes.Equal(prior.Value, raw) {
			if len(issuerPins) != 0 {
				request := targetJobRequest(j)
				keys := keysFor(s.root, request, 0, "")
				issuerPins = append(issuerPins, recordCondition(devicePolicyTargetJobPrefix(keys)+"results/"+ticket.ID, prior))
				_, err := s.readAuthorizedWorkRanges(ctx, request, keys, issuerPins, nil)
				return err
			}
			return nil
		}
		return domain.ErrDevicePolicyTargetProof
	}
	now := time.Now()
	if !ticket.LiveAt(now) || report.ObservedAt.After(now.Add(2*time.Second)) {
		return domain.ErrDevicePolicyTargetProof
	}
	r := targetJobRequest(j)
	keys := keysFor(s.root, r, 0, "")
	prefix := devicePolicyTargetJobPrefix(keys)
	_, existing, _, guards, err := s.lookupDeviceTargetJob(ctx, r, scope, ticket.ID)
	if err != nil || existing != nil {
		return controller.ErrOutcomeUnknown
	}
	guards = append(guards, s.authConditions(keys, r.AuthorizationFence)...)
	guards = append(guards, issuerPins...)
	guards = append(guards, clientv3.Compare(clientv3.Value(prefix+"current"), "=", ticket.ID))
	resultKey := prefix + "results/" + ticket.ID
	writes := []clientv3.Op{clientv3.OpPut(resultKey, string(raw))}
	if report.FailureCode == "" {
		var inputs domain.CompilationInputs
		if len(report.Linux) != 0 {
			inputs, err = compiler.LinuxDevicePolicyTargetInputs(ticket, report.Linux)
		} else if report.OPNsense != nil {
			inputs, err = compiler.OPNsenseDevicePolicyTargetInputs(ticket, *report.OPNsense)
		} else {
			inputs, err = compiler.OpenWrtDevicePolicyTargetInputs(ticket, report.OpenWrt)
		}
		if err != nil {
			return err
		}
		rawInputs, err := json.Marshal(inputs)
		if err != nil || len(rawInputs) > maxCompilationInputs {
			return domain.ErrDevicePolicyTargetProof
		}
		unused, err := s.pinUnusedDevicePolicyTarget(ctx, r, scope)
		if err != nil {
			return err
		}
		guards = append(guards, unused...)
		key := inputsKey(keys)
		owner, _ := json.Marshal(devicePolicyTargetOwner{Scope: scope, ResourceID: r.ResourceID, ProofDigest: digestBytes(raw), InputDigest: digestBytes(rawInputs)})
		writes = append(writes, clientv3.OpPut(key, string(rawInputs)), clientv3.OpPut(inputGenerationKey(key, 1), string(rawInputs)),
			clientv3.OpPut(inputFenceKey(key), inputFenceValue(1, rawInputs)), clientv3.OpPut(devicePolicyTargetSealKey(keys), string(owner)),
			clientv3.OpPut(devicePolicyTargetNodeKey(s.root, scope), string(owner)))
	}
	if !ticket.LiveAt(time.Now()) {
		return domain.ErrDevicePolicyTargetProof
	}
	written, err := s.txn(ctx).If(uniqueDevicePolicyGuards(guards)...).Then(writes...).Else(clientv3.OpGet(resultKey)).Commit()
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	if written.Succeeded {
		return nil
	}
	replayed, err := transactionReads(written.Responses, 1)
	if err == nil && immutableKV(replayed[0]) && bytes.Equal(replayed[0].Value, raw) {
		return nil
	}
	return controller.ErrOutcomeUnknown
}
