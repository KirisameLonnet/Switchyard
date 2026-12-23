package etcd

import (
	"context"
	"strconv"
	"strings"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
)

// StartAutomatedPolicyPreparation serves unattended callers that derive their
// operation ID from the candidate, so they cannot choose a fresh one after a
// job ended. A pending or ready job is reused. A failed or expired job is
// replaced by the next numbered attempt, at most one per call, so the caller's
// schedule bounds the retry rate. The replaced job and its result are deleted
// in the same transaction: a repeating failure keeps a single job.
//
// Interactive callers use StartPolicyPreparation, where one operation ID always
// names the same job.
func (s *Store) StartAutomatedPolicyPreparation(ctx context.Context, r controller.AtomicCommit, operationID string) (PolicyPreparationView, error) {
	var empty PolicyPreparationView
	if s == nil || s.writer == nil || !validPolicyPreparationScope(r) || !sandboxNodeID(operationID) {
		return empty, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, r, 0, "")
	candidateKey := preparationCandidateKey(keys, r.ActorID, r.Content)
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, []clientv3.Op{clientv3.OpGet(candidateKey)})
	if err != nil {
		return empty, err
	}
	// The candidate key names the latest job for this actor and content.
	candidate := oneWorkListRow(rows[0])
	if candidate == nil {
		return s.StartPolicyPreparation(ctx, r, operationID)
	}
	id := string(candidate.Value)
	if !durableAuthRecord(candidate, 64) || !validDigest(id) {
		return empty, controller.ErrOutcomeUnknown
	}
	jobKey := policyPreparationPrefix(keys) + "jobs/" + id
	rows, err = s.readAuthorizedWorkRanges(ctx, r, keys, []clientv3.Cmp{recordCondition(candidateKey, candidate)},
		[]clientv3.Op{clientv3.OpGet(jobKey)})
	if err != nil {
		return empty, err
	}
	row := oneWorkListRow(rows[0])
	record, err := decodePreparationJob(row, r.TenantID, r.ResourceID, id)
	if err != nil {
		return empty, err
	}
	attempt, own := preparationAttempt(record.Job.OperationID, operationID)
	if !own || record.Job.BaseRevision != r.ExpectedRevision {
		return s.StartPolicyPreparation(ctx, r, operationID)
	}
	view, err := s.GetPolicyPreparation(ctx, r, id)
	if err != nil || view.State == "pending" || view.State == "ready" {
		return view, err
	}
	return s.startPolicyPreparation(ctx, r, operationID+preparationAttemptSeparator+strconv.FormatUint(attempt+1, 10),
		policyPreparationSpec{superseded: row})
}

const preparationAttemptSeparator = "-attempt-"

// preparationAttempt reports which attempt of base an operation ID names.
func preparationAttempt(operationID, base string) (uint64, bool) {
	if operationID == base {
		return 0, true
	}
	suffix, found := strings.CutPrefix(operationID, base+preparationAttemptSeparator)
	if !found {
		return 0, false
	}
	attempt, err := strconv.ParseUint(suffix, 10, 63)
	return attempt, err == nil && attempt != 0
}
