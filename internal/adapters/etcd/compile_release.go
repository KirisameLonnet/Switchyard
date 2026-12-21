package etcd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/compileworker"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const (
	maxCompilationInputs = 576 << 10
	maxConfigRecord      = 256 << 10
	maxReleaseArtifact   = 256 << 10
)

var ErrCompilationInputsConflict = errors.New("compilation input generation conflict")

type releaseRecord struct {
	TenantID        string `json:"tenant_id"`
	ResourceID      string `json:"resource_id"`
	WorkID          string `json:"work_id"`
	Revision        uint64 `json:"revision"`
	InputGeneration uint64 `json:"input_generation"`
	PlanHash        string `json:"plan_hash"`
	Artifact        []byte `json:"artifact,omitempty"`
	ObjectDigest    string `json:"object_digest,omitempty"`
	ObjectSize      int    `json:"object_size,omitempty"`
}

type preparedRelease struct {
	conditions     []clientv3.Cmp
	inputWrites    []clientv3.Op
	record         releaseRecord
	encoded        string
	artifactDigest string
}

func inputsKey(keys commitKeys) string  { return keys.current + "-compilation-inputs" }
func releaseKey(keys commitKeys) string { return keys.work + "-release" }

func inputFenceKey(inputKey string) string { return inputKey + "-generation" }

func inputFenceValue(generation uint64, value []byte) string {
	return strconv.FormatUint(generation, 10) + ":" + digestBytes(value)
}

func inputGenerationKey(key string, generation uint64) string {
	return key + "/" + strconv.FormatUint(generation, 10)
}

func firstInputGeneration(key string) clientv3.Op {
	return clientv3.OpGet(key+"/", clientv3.WithPrefix(), clientv3.WithLimit(1), clientv3.WithKeysOnly())
}

// RegisterCompilationInputs is an operator write under the independent
// authority. A generation is never replaced in place. An exact retry of the
// current generation is safe following an uncertain operator response.
func (s *Store) RegisterCompilationInputs(ctx context.Context, raw []byte) error {
	var inputs domain.CompilationInputs
	if s == nil || s.writer == nil || ctx == nil || len(raw) == 0 || len(raw) > maxCompilationInputs ||
		decode(raw, &inputs) != nil || !sandboxNodeID(inputs.TenantID) ||
		!sandboxNodeID(inputs.ResourceID) || inputs.Generation == 0 {
		return controller.ErrInvalidRequest
	}
	if compiler.CompilationInputsRequestOpenWrtRemoval(inputs) || compiler.CompilationInputsRequestOpenWrtBootstrap(inputs) || compiler.CompilationInputsRequestOPNsenseRemoval(inputs) ||
		compiler.CompilationInputsContainPinnedLinuxMeshDNS(inputs) {
		return controller.ErrInvalidRequest
	}
	value, err := json.Marshal(inputs)
	if err != nil || len(value) > maxCompilationInputs {
		return controller.ErrInvalidRequest
	}
	// Validate the complete observation shapes and ownership through the
	// same backend used by preview and publication.
	seed, err := json.Marshal(map[string]any{
		"schemaVersion": "switchyard.intent.v1", "tenantId": inputs.TenantID,
		"defaultAction": map[string]string{"kind": "block"}, "addressGroups": []string{}, "rules": []string{},
	})
	if err != nil {
		return controller.ErrInvalidRequest
	}
	version, snapshots, err := releaseSnapshots(inputs, 1, seed)
	if err != nil {
		return errors.Join(controller.ErrInvalidRequest, err)
	}
	if err := compiler.ValidateObservations(inputs.TenantID, version, snapshots); err != nil {
		return errors.Join(controller.ErrInvalidRequest, err)
	}
	if err := compiler.ValidateCompilationRoleReservation(inputs); err != nil {
		return errors.Join(controller.ErrInvalidRequest, err)
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: inputs.TenantID, ResourceID: inputs.ResourceID}, 0, "")
	key := inputsKey(keys)
	fenceKey := inputFenceKey(key)
	past := inputGenerationKey(key, inputs.Generation)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), firstInputGeneration(key), clientv3.OpGet(fenceKey)).Commit()
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	records, err := transactionReads(reply.Responses, 3)
	if err != nil || (records[0] == nil) != (records[1] == nil) {
		return controller.ErrOutcomeUnknown
	}
	current, err := decodeCompilationInputs(records[0], inputs.TenantID, inputs.ResourceID)
	if err != nil {
		return err
	}
	conditions, err := s.pinCompilationInputs(ctx, key, records[0], current.Generation, nil)
	if err != nil {
		return err
	}
	meshGuards, err := s.meshPublicationGuards(ctx, inputs, nil)
	if err != nil {
		return err
	}
	conditions = append(conditions, meshGuards...)
	conditions = append(conditions, recordCondition(devicePolicyTargetSealKey(keys), nil))
	fence := records[2]
	if fence != nil && (records[0] == nil || !durableAuthRecord(fence, 128) ||
		string(fence.Value) != inputFenceValue(current.Generation, records[0].Value)) {
		return controller.ErrOutcomeUnknown
	}
	conditions = append(conditions, recordCondition(fenceKey, fence))
	publishFence := clientv3.OpPut(fenceKey, inputFenceValue(inputs.Generation, value))
	var writes []clientv3.Op
	if current.Generation == inputs.Generation && string(records[0].Value) == string(value) {
		// Operators can repair a missing fence for registrations from before
		// it was introduced by retrying the exact immutable inputs.
		if fence != nil {
			return nil
		}
		writes = []clientv3.Op{publishFence}
	} else {
		if current.Generation >= inputs.Generation || inputs.Generation-current.Generation != 1 {
			return ErrCompilationInputsConflict
		}
		if current.Generation != 0 {
			conditions = append(conditions, clientv3.Compare(clientv3.Version(past), "=", 0))
		}
		writes = []clientv3.Op{clientv3.OpPut(key, string(value)), clientv3.OpPut(past, string(value)), publishFence}
		bindingPins, err := s.pinRoleBindingInputs(ctx, inputs, current)
		if err != nil {
			return err
		}
		conditions = append(conditions, bindingPins.conditions...)
		writes = append(writes, bindingPins.writes...)
	}
	reply, err = s.txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return controller.ErrOutcomeUnknown
	}
	return nil
}

func (s *Store) pinCompilationInputs(ctx context.Context, key string, pointer *mvccpb.KeyValue, generation uint64, auth []clientv3.Cmp) ([]clientv3.Cmp, error) {
	conditions := []clientv3.Cmp{recordCondition(key, pointer)}
	if pointer == nil {
		return append(conditions, clientv3.Compare(clientv3.Version(key+"/"), "=", 0).WithPrefix()), nil
	}
	past := inputGenerationKey(key, generation)
	reply, err := s.txn(ctx).If(append(auth, conditions...)...).Then(clientv3.OpGet(past)).Commit()
	if err != nil || !reply.Succeeded {
		return nil, controller.ErrOutcomeUnknown
	}
	records, err := transactionReads(reply.Responses, 1)
	if err != nil || !durableAuthRecord(records[0], maxCompilationInputs) || !immutableKV(records[0]) ||
		records[0].ModRevision != pointer.ModRevision || string(records[0].Value) != string(pointer.Value) {
		return nil, controller.ErrOutcomeUnknown
	}
	return append(conditions, recordCondition(past, records[0])), nil
}

func recordCondition(key string, value *mvccpb.KeyValue) clientv3.Cmp {
	if value == nil {
		return clientv3.Compare(clientv3.Version(key), "=", 0)
	}
	return clientv3.Compare(clientv3.ModRevision(key), "=", value.ModRevision)
}

func decodeCompilationInputs(kv *mvccpb.KeyValue, tenant, resource string) (domain.CompilationInputs, error) {
	var inputs domain.CompilationInputs
	if kv == nil {
		return inputs, nil
	}
	if !durableAuthRecord(kv, maxCompilationInputs) || decode(kv.Value, &inputs) != nil || inputs.TenantID != tenant ||
		inputs.ResourceID != resource || inputs.Generation == 0 {
		return domain.CompilationInputs{}, controller.ErrOutcomeUnknown
	}
	return inputs, nil
}

func releaseSnapshots(inputs domain.CompilationInputs, nextRevision uint64, content []byte) (string, []domain.Snapshot, error) {
	if inputs.Inventory.Kind != domain.SnapshotInventory || inputs.Capabilities.Kind != domain.SnapshotCapabilities ||
		inputs.Sources.Kind != domain.SnapshotSources {
		return "", nil, compiler.ErrCompile
	}
	backend, err := compiler.ReleaseCompilerVersion(inputs.Capabilities)
	if err != nil {
		return "", nil, err
	}
	// The intent version carries the authoritative resource and input
	// generation, so the same bytes in a different scope cannot be reused.
	version := "resource-" + digestBytes([]byte(inputs.ResourceID)) + "." +
		strconv.FormatUint(nextRevision, 10) + "." + strconv.FormatUint(inputs.Generation, 10)
	return backend, []domain.Snapshot{
		{Kind: domain.SnapshotIntent, Version: version, Digest: digestBytes(content), Content: content},
		inputs.Inventory, inputs.Capabilities, inputs.Sources,
	}, nil
}

// WithCompiler returns an assembly-time copy that sends frozen inputs to the executor.
func (s *Store) WithCompiler(executor compileworker.Executor) *Store {
	configured := *s
	configured.compiler = executor
	return &configured
}

func (s *Store) compile(ctx context.Context, request compileworker.Request) ([]byte, string, error) {
	executor := s.compiler
	if executor == nil {
		executor = compileworker.Local{}
	}
	result, err := executor.Compile(ctx, request)
	return result.Artifact, result.PlanHash, err
}

func (s *Store) compileRelease(ctx context.Context, inputs domain.CompilationInputs, nextRevision uint64, content []byte, operationID string) ([]byte, string, error) {
	if err := compiler.ValidateCompilationRoleReservation(inputs); err != nil {
		return nil, "", controller.RejectCompilation(err)
	}
	version, snapshots, err := releaseSnapshots(inputs, nextRevision, content)
	if err != nil {
		return nil, "", controller.RejectCompilation(err)
	}
	return s.compile(ctx, compileworker.Request{Kind: compileworker.Policy, OperationID: operationID,
		TenantID: inputs.TenantID, CompilerVersion: version, Snapshots: snapshots})
}

func digestBytes(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func validWorkPlan(work workRecord) bool {
	return work.PlanHash == "" && work.ArtifactDigest == "" ||
		validDigest(work.PlanHash) && validDigest(work.ArtifactDigest)
}

func verifyWorkRelease(work workRecord, workKV, releaseKV *mvccpb.KeyValue) bool {
	if work.PlanHash == "" {
		return releaseKV == nil
	}
	if releaseKV == nil || workKV.CreateRevision != releaseKV.CreateRevision {
		return false
	}
	_, valid := readPublication(releaseKV, work.TenantID, work.ResourceID, work.WorkID, work.Revision, work.PlanHash, work.ArtifactDigest)
	return valid
}

// readCompilationScope reads the registration and current intent under
// the same authorized store transaction. An empty registration is represented
// by a nil kv and must be compared before a legacy intent-only write.
func (s *Store) readCompilationScope(ctx context.Context, r controller.AtomicCommit, keys commitKeys, expected uint64) (domain.CompilationInputs, []clientv3.Cmp, error) {
	empty := domain.CompilationInputs{}
	auth := s.authConditions(keys, r.AuthorizationFence)
	key := inputsKey(keys)
	reply, err := s.txn(ctx).If(auth...).
		Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(key),
			clientv3.OpGet(keys.current), clientv3.OpGet(keys.identity), clientv3.OpGet(keys.history, clientv3.WithPrefix(), clientv3.WithLimit(1), clientv3.WithKeysOnly()),
			firstInputGeneration(key)).Commit()
	if err != nil {
		return empty, nil, publicationStorageFailure("read publication compilation inputs", err)
	}
	if !reply.Succeeded {
		return empty, nil, controller.ErrAuthorizationChanged
	}
	records, err := transactionReads(reply.Responses, 7)
	if err != nil || (records[2] == nil) != (records[6] == nil) {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if !validFence(records[0], records[1], r) {
		return empty, nil, controller.ErrAuthorizationChanged
	}
	current, err := readCurrent(records[3])
	if err != nil || (current.Revision == 0) != (records[4] == nil && records[5] == nil) ||
		current.Revision != 0 && (!immutableKV(records[4]) || !immutableKV(records[5])) {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if current.Revision != expected {
		return empty, nil, controller.ErrRevisionConflict
	}
	inputs, err := decodeCompilationInputs(records[2], r.TenantID, r.ResourceID)
	if err != nil {
		return empty, nil, err
	}
	conditions, err := s.pinCompilationInputs(ctx, key, records[2], inputs.Generation, auth)
	return inputs, conditions, err
}

// PreviewCompilation rechecks the commit-role authorization and the requested
// baseline. The returned hash has no effect until a submit compares it.
func (s *Store) PreviewCompilation(ctx context.Context, request controller.AtomicCommit) (string, error) {
	if domain.IsRoleBindingResourceID(request.ResourceID) || domain.IsObjectLibraryResourceID(request.ResourceID) || domain.IsEgressTargetResourceID(request.ResourceID) {
		return "", controller.ErrInvalidRequest
	}
	if s == nil || s.writer == nil || request.ExpectedRevision == math.MaxUint64 {
		return "", controller.ErrOutcomeUnknown
	}
	keys := keysFor(s.root, request, 0, "")
	inputs, inputGuards, err := s.readCompilationScope(ctx, request, keys, request.ExpectedRevision)
	if err != nil {
		return "", err
	}
	if request.ExpectedInputGeneration != 0 && inputs.Generation != request.ExpectedInputGeneration {
		return "", controller.ErrRevisionConflict
	}
	if _, err := s.policyPackagePublicationConditions(ctx, request); err != nil {
		return "", err
	}
	if inputs.Generation == 0 {
		return "", validatePolicyPackagePublication(request)
	}
	inputs, preparedPins, _, continuation, err := s.usePolicyPreparation(ctx, keys, request, inputs)
	if err != nil {
		return "", err
	}
	if continuation != nil {
		if _, err := s.readAuthorizedWorkRanges(ctx, request, keys, uniqueDevicePolicyGuards(append(inputGuards, preparedPins...)), nil); err != nil {
			return "", err
		}
		return continuation.hash, nil
	}
	rebindPins, err := s.meshRebindPublicationGuards(ctx, request, inputs)
	if err != nil {
		return "", err
	}
	meshGuards, err := s.meshPublicationGuards(ctx, inputs, &request.ExpectedRevision)
	if err != nil {
		return "", err
	}
	retirementGuards, err := s.meshRetirementPublicationGuards(ctx, request, inputs)
	if err != nil {
		return "", err
	}
	meshGuards = append(meshGuards, retirementGuards...)
	artifact, hash, err := s.compileRelease(ctx, inputs, request.ExpectedRevision+1, request.Content, request.RequestID)
	if err != nil {
		return "", err
	}
	if len(artifact) > maxReleaseArtifact && s.releaseObjects == nil {
		return "", controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unsupported-capability", Field: "storage.releaseObjects", Details: "large publication storage is unavailable"})
	}
	slotGuards, _, err := s.releaseTargetReservations(ctx, request, inputs, artifact, hash)
	if err != nil {
		return "", err
	}
	nativeGuards, err := s.pinNativePolicyPublication(ctx, request, inputs.Generation, artifact, hash)
	if err != nil {
		return "", err
	}
	guards := append(preparedPins, meshGuards...)
	guards = append(guards, rebindPins...)
	if request.ExpectedInputGeneration != 0 {
		guards = append(guards, inputGuards...)
	}
	guards = append(guards, slotGuards...)
	guards = append(guards, nativeGuards...)
	if len(guards) != 0 {
		if _, err := s.readAuthorizedWorkRanges(ctx, request, keys, uniqueDevicePolicyGuards(guards), nil); err != nil {
			return "", err
		}
	}
	return hash, nil
}

func (s *Store) prepareRelease(ctx context.Context, request controller.AtomicCommit, keys commitKeys, next uint64, workID string, currentPublished bool) (preparedRelease, error) {
	var result preparedRelease
	if s.writer == nil {
		if request.PlanHash != "" {
			return result, controller.ErrPlanConflict
		}
		return result, nil
	}
	inputs, conditions, err := s.readCompilationScope(ctx, request, keys, next-1)
	if err != nil {
		return result, err
	}
	result.conditions = conditions
	if inputs.Generation == 0 && currentPublished {
		return result, controller.ErrOutcomeUnknown
	}
	if inputs.Generation == 0 && request.PlanHash == "" {
		guard, err := s.devicePolicyPublicationGuard(ctx, request)
		if err != nil {
			return preparedRelease{}, err
		}
		result.conditions = append(result.conditions, guard...)
		return result, validatePolicyPackagePublication(request)
	}
	if inputs.Generation == 0 || request.PlanHash == "" {
		return result, controller.ErrPlanConflict
	}
	scope, native := compiler.PolicyPreparationScope(inputs)
	inputs, preparedPins, writes, continuation, err := s.usePolicyPreparation(ctx, keys, request, inputs)
	if err != nil {
		return result, err
	}
	result.conditions = append(result.conditions, preparedPins...)
	if continuation != nil {
		if continuation.hash != request.PlanHash {
			return result, controller.ErrPlanConflict
		}
		pins, intent, err := s.preparePFContinuationIntent(ctx, *continuation, workID)
		if err != nil {
			return result, err
		}
		result.conditions = uniqueDevicePolicyGuards(append(result.conditions, pins...))
		result.inputWrites = append(writes, intent...)
		result.record = releaseRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, WorkID: workID,
			Revision: next, InputGeneration: inputs.Generation, PlanHash: continuation.hash, Artifact: continuation.artifact}
		result.artifactDigest = digestBytes(continuation.artifact)
		raw, err := json.Marshal(result.record)
		result.encoded = string(raw)
		return result, err
	}
	if native {
		if _, static := s.writer.head.routedSigner(scope); !static {
			platform := verifiedEnrolledExecutionPlatform(inputs)
			if platform == "" || len(writes) == 0 {
				return result, devicePolicyUnavailable("native execution is not authorized for the node")
			}
			worker, err := s.enrolledNativePolicyStore(ctx, scope, request.ResourceID, "", platform, false)
			if err != nil {
				return result, err
			}
			result.conditions = uniqueDevicePolicyGuards(append(result.conditions, worker.enrollment.guards...))
		}
	}
	result.inputWrites = writes
	rebindPins, err := s.meshRebindPublicationGuards(ctx, request, inputs)
	if err != nil {
		return result, err
	}
	result.conditions = append(result.conditions, rebindPins...)
	meshGuards, err := s.meshPublicationGuards(ctx, inputs, &request.ExpectedRevision)
	if err != nil {
		return result, err
	}
	retirementGuards, err := s.meshRetirementPublicationGuards(ctx, request, inputs)
	if err != nil {
		return result, err
	}
	meshGuards = append(meshGuards, retirementGuards...)
	result.conditions = append(result.conditions, meshGuards...)
	artifact, hash, err := s.compileRelease(ctx, inputs, next, request.Content, request.RequestID)
	if err != nil {
		return result, err
	}
	if hash != request.PlanHash {
		return result, controller.ErrPlanConflict
	}
	slotGuards, slotWrites, err := s.releaseTargetReservations(ctx, request, inputs, artifact, hash)
	if err != nil {
		return result, err
	}
	result.conditions = append(result.conditions, slotGuards...)
	result.inputWrites = append(result.inputWrites, slotWrites...)
	predecessor, err := s.pinNativePolicyPublication(ctx, request, inputs.Generation, artifact, hash)
	if err != nil {
		return result, err
	}
	result.conditions = append(result.conditions, predecessor...)
	result.record = releaseRecord{TenantID: request.TenantID, ResourceID: request.ResourceID,
		WorkID: workID, Revision: next, InputGeneration: inputs.Generation, PlanHash: hash, Artifact: artifact}
	result.artifactDigest = digestBytes(artifact)
	if len(artifact) > maxReleaseArtifact {
		result.record.ObjectDigest, result.record.ObjectSize = result.artifactDigest, len(artifact)
		result.record.Artifact = nil
		if s.releaseObjects == nil || s.releaseObjects.Stage(ctx, result.record.objectReference(), artifact) != nil {
			return preparedRelease{}, controller.ErrOutcomeUnknown
		}
	}
	record, err := json.Marshal(result.record)
	if err != nil {
		return result, controller.ErrPlanRejected
	}
	result.encoded = string(record)
	return result, nil
}

func validatePolicyPackagePublication(request controller.AtomicCommit) error {
	if !domain.IsManagedPolicyPackageID(request.ResourceID) {
		return nil
	}
	_, err := compiler.AnalyzeIntentSnapshot(request.TenantID, domain.Snapshot{
		Kind: domain.SnapshotIntent, Version: "policy-package-publication",
		Digest: digestBytes(request.Content), Content: request.Content,
	})
	if err != nil {
		return controller.RejectCompilation(err)
	}
	return nil
}
