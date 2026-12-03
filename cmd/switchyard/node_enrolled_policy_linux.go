//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func enrolledPolicyExecutor(platform domain.NodeEnrollmentPlatform, scope domain.NodeRecoveryScope, options enrolledPolicyConfig, key ed25519.PrivateKey) (policyPreparationExecutor, enrolledTargetPreflight, error) {
	if platform != domain.NodeEnrollmentOpenWrt || options.OPNsenseModel != nil || options.OPNsenseManagement != nil {
		return nil, nil, errEnrolledPolicyConfig
	}
	lease := options.OpenWrtLease
	var verify enrolledTargetPreflight
	if model := options.OpenWrtModel; model != nil {
		if len(options.OpenWrtRouteLeases) == 0 || lease != nil && *lease != model.Lease {
			return nil, nil, errEnrolledPolicyConfig
		}
		lease = &model.Lease
		verify = func(ctx context.Context, challenge domain.DevicePolicyTargetChallenge, key ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error) {
			return agent.ReportableOpenWrtDevicePolicyTarget(ctx, challenge, *model, options.OpenWrtRouteLeases, key)
		}
	} else if len(options.OpenWrtRouteLeases) != 0 {
		return nil, nil, errEnrolledPolicyConfig
	}
	if lease == nil || !lease.Valid() {
		return nil, nil, errEnrolledPolicyConfig
	}
	return func(ctx context.Context, job domain.PolicyPreparationJob, resolved domain.ResolvedPolicy) ([]byte, string) {
		if job.OpenWrtMesh != nil {
			if options.OpenWrtManagement == nil {
				return nil, domain.OpenWrtTerminalManagement
			}
			facts, err := agent.PrepareOpenWrtMeshTerminal(ctx, job, resolved, *options.OpenWrtManagement, key)
			if errors.Is(err, agent.ErrJournalBusy) {
				return nil, retryPolicyPreparation
			}
			if errors.Is(err, openwrt.ErrMeshForwarding) {
				return nil, domain.PolicyPreparationOpenWrtForwarding
			}
			if errors.Is(err, compiler.ErrOpenWrtMeshSourceOccupied) {
				return nil, domain.PolicyPreparationOpenWrtSourceOccupied
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "node OpenWrt terminal preflight failed:", err)
				if code := agent.OpenWrtMeshPreflightCode(err); code != "" {
					return nil, code
				}
				return nil, "native-preflight-failed"
			}
			if facts.Model.Lease != *lease {
				return nil, domain.OpenWrtTerminalLease
			}
			raw, err := json.Marshal(facts)
			if err != nil {
				return nil, "native-preflight-failed"
			}
			return raw, ""
		}
		projection, err := compiler.DecodeDevicePolicyPreparation(job)
		if err != nil || projection.Scope != scope || projection.OpenWrt == nil || projection.OpenWrt.Model.Lease != *lease {
			return nil, "unsupported-capability"
		}
		facts, err := agent.PrepareOpenWrtDevicePolicy(ctx, resolved, *projection.OpenWrt, job.BaseRevision != 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, "node OpenWrt policy preflight failed:", err)
			return nil, "native-preflight-failed"
		}
		if options.OpenWrtManagement != nil {
			if err := agent.VerifyOpenWrtPolicyExecution(ctx, *options.OpenWrtManagement, facts.Preparation); err != nil {
				fmt.Fprintln(os.Stderr, "node OpenWrt policy management verification failed:", err)
				return nil, "native-preflight-failed"
			}
			facts.EnrolledExecutionVerified = true
		}
		raw, err := json.Marshal(facts)
		if err != nil {
			return nil, "native-preflight-failed"
		}
		return raw, ""
	}, verify, nil
}

func pollEnrolledPolicyInstallation(ctx context.Context, client v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	admission domain.PolicyPreparationAdmission, options enrolledPolicyConfig, key ed25519.PrivateKey, progress *enrolledPolicyInstallStatus,
) {
	if options.OpenWrtManagement == nil || admission.Platform != domain.NodeEnrollmentOpenWrt {
		return
	}
	lease := options.OpenWrtLease
	if options.OpenWrtModel != nil {
		lease = &options.OpenWrtModel.Lease
	}
	if lease == nil {
		return
	}
	signer := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	read := func(ctx context.Context, operation string) (*etcd.EnrolledOpenWrtPolicyAssignment, error) {
		deadline, stop := context.WithTimeout(ctx, 6*time.Second)
		defer stop()
		reply, err := client.PollEnrolledDevicePolicyInstall(deadline, &v1.PollEnrolledDevicePolicyInstallRequest{
			ResourceId: options.ResourceID, OperationId: operation})
		if err != nil || len(reply.GetAssignment()) == 0 {
			return nil, err
		}
		return readEnrolledOpenWrtPolicyAssignment(reply.GetAssignment(), options.ResourceID, operation, *lease, admission.Authority, signer)
	}
	initial, err := read(ctx, "")
	if err != nil {
		if code := "assignment: " + status.Code(err).String(); ctx.Err() == nil && code != progress.lastError {
			progress.lastError = code
			fmt.Fprintln(os.Stderr, "node OpenWrt policy assignment unavailable:", code)
		}
		return
	}
	if initial == nil {
		return
	}
	permit := initial.Permit
	if progress.operation != permit.OperationID {
		*progress = enrolledPolicyInstallStatus{operation: permit.OperationID}
	}
	if initial.Receipt != nil {
		if time.Now().Before(progress.nextObservation) {
			return
		}
		_, err = observeOpenWrtPolicyAndReport(ctx, *options.OpenWrtManagement, key, client, *initial.Receipt)
		progress.nextObservation = time.Now().Add(10 * time.Second)
	} else {
		readAssignment := func(ctx context.Context) (agent.OpenWrtPolicyAssignment, error) {
			latest, err := read(ctx, permit.OperationID)
			if err != nil || latest == nil || latest.Receipt != nil || latest.Permit != permit || !bytes.Equal(initial.Artifact, latest.Artifact) {
				return agent.OpenWrtPolicyAssignment{}, etcd.ErrBlockPermit
			}
			native, err := compiler.VerifyScopedOpenWrtPolicyArtifact(latest.Artifact, scope, permit.PlanHash)
			if err != nil || native.Plan.Model.Lease != *lease || !native.Plan.EnrolledExecutionVerified {
				return agent.OpenWrtPolicyAssignment{}, etcd.ErrBlockRelease
			}
			return agent.OpenWrtPolicyAssignment{Permit: permit, Plan: native.Plan}, nil
		}
		err = applyOpenWrtPolicyAndReport(ctx, *options.OpenWrtManagement, key, client, permit,
			func(ctx context.Context) (string, uint64, error) {
				_, err := readAssignment(ctx)
				return admission.Authority.ID, admission.Authority.Generation, err
			}, readAssignment)
	}
	if err == nil {
		progress.lastError = ""
	} else if ctx.Err() == nil && err.Error() != progress.lastError {
		progress.lastError = err.Error()
		fmt.Fprintln(os.Stderr, "node OpenWrt policy installation or readback pending:", err)
	}
}

func readEnrolledOpenWrtPolicyAssignment(wire []byte, resource, operation string, lease domain.OpenWrtForwardLease,
	authority domain.IdentityAuthority, signer domain.NodeRecoverySigner,
) (*etcd.EnrolledOpenWrtPolicyAssignment, error) {
	var assignment etcd.EnrolledOpenWrtPolicyAssignment
	if len(wire) > domain.EnrolledPolicyAssignmentLimit || json.Unmarshal(wire, &assignment) != nil {
		return nil, etcd.ErrBlockPermit
	}
	p := assignment.Permit
	if p.RecoveryScope() != signer.Scope || p.Epoch != authority.Epoch || p.ReleaseResourceID != resource ||
		p.Platform != domain.InitialBlockOpenWrtPolicy || p.LeaseID != lease.LeaseID ||
		p.OperationID == "" || operation != "" && p.OperationID != operation || p.TargetRevision <= p.PreviousRevision ||
		(len(assignment.Artifact) == 0) != (assignment.Receipt != nil) {
		return nil, etcd.ErrBlockPermit
	}
	if assignment.Receipt == nil {
		expires, err := time.Parse(time.RFC3339, p.ExpiresAt)
		if err != nil || !time.Now().Before(expires) {
			return nil, etcd.ErrBlockPermit
		}
	} else if assignment.Receipt.Installation.Permit != p || assignment.Receipt.Installation.AuthorityGeneration != authority.Generation ||
		assignment.Receipt.Verify(authority.ID, signer) != nil {
		return nil, domain.ErrOpenWrtRoutedReceipt
	}
	canonical, err := json.Marshal(assignment)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, etcd.ErrBlockPermit
	}
	return &assignment, nil
}
