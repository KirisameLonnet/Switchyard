package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type policyPreparationExecutor func(context.Context, domain.PolicyPreparationJob, domain.ResolvedPolicy) ([]byte, string)

const retryPolicyPreparation = "retry-local-preparation"

func startPolicyPreparationFollower(ctx context.Context, receiver v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope, resource string,
	key ed25519.PrivateKey, prepare policyPreparationExecutor,
) func() {
	if resource == "" {
		return func() {}
	}
	worker, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runPolicyPreparationFollower(worker, receiver, scope, resource, key, prepare)
	}()
	return func() {
		stop()
		<-done
	}
}

func runPolicyPreparationFollower(ctx context.Context, receiver v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	resource string, key ed25519.PrivateKey, prepare policyPreparationExecutor,
) {
	var lastJob, lastResult []byte
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, 6*time.Second)
		reply, err := receiver.PollPolicyPreparation(read, &v1.PollPolicyPreparationRequest{ResourceId: resource})
		cancel()
		wire := reply.GetJob()
		if err == nil && len(wire) != 0 {
			job, expires, valid := readPolicyPreparationJob(wire, scope, resource)
			if valid {
				if !bytes.Equal(lastJob, wire) {
					lastJob, lastResult = nil, nil
					result := preparePolicyJob(ctx, job, expires, key, prepare)
					if len(result) != 0 {
						lastJob, lastResult = wire, result
					}
				}
				if len(lastResult) != 0 {
					report, cancel := context.WithTimeout(ctx, 6*time.Second)
					_, err := receiver.ReportPolicyPreparation(report, &v1.ReportPolicyPreparationRequest{SignedResult: lastResult})
					cancel()
					if err != nil {
						slog.Warn("report policy preparation failed", "job", job.JobID, "resource", resource, "error", err)
					}
				}
			}
		} else if err == nil {
			lastJob, lastResult = nil, nil
		}
		waitRoutedRetry(ctx, 3*time.Second)
	}
}

func readPolicyPreparationJob(wire []byte, scope domain.NodeRecoveryScope, resource string) (domain.PolicyPreparationJob, time.Time, bool) {
	var job domain.PolicyPreparationJob
	if len(wire) > 2<<20 || json.Unmarshal(wire, &job) != nil || !job.Valid() ||
		job.Scope != scope || job.ResourceID != resource {
		return job, time.Time{}, false
	}
	expires, err := time.Parse(time.RFC3339, job.ExpiresAt)
	if err != nil || !expires.After(time.Now()) {
		return job, time.Time{}, false
	}
	canonical, err := json.Marshal(job)
	return job, expires, err == nil && bytes.Equal(wire, canonical)
}

func preparePolicyJob(ctx context.Context, job domain.PolicyPreparationJob, expires time.Time, key ed25519.PrivateKey, prepare policyPreparationExecutor) []byte {
	var data []byte
	var failure string
	resolved, err := compiler.ResolvePreparationIntent(job)
	if err != nil {
		failure = "invalid-intent"
	} else {
		deadline := time.Now().Add(45 * time.Second)
		if expires.Before(deadline) {
			deadline = expires
		}
		preflight, stop := context.WithDeadline(ctx, deadline)
		data, failure = prepare(preflight, job, resolved)
		stop()
		if failure == retryPolicyPreparation {
			return nil
		}
		if failure == "" && (len(data) == 0 || len(data) > domain.PolicyPreparationCapabilityLimit) {
			slog.Warn("policy preparation capabilities exceed limit", "job", job.JobID, "resource", job.ResourceID, "bytes", len(data), "limit", domain.PolicyPreparationCapabilityLimit)
			data, failure = nil, "unsupported-capability"
		}
	}
	if ctx.Err() != nil || !expires.After(time.Now()) {
		return nil
	}
	proof, err := domain.SignPolicyPreparationResult(job, data, failure, key)
	if err != nil {
		return nil
	}
	wire, err := json.Marshal(proof)
	if err != nil {
		return nil
	}
	return wire
}
