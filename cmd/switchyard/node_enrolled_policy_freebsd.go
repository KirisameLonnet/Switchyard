//go:build freebsd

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
	"path/filepath"
	"reflect"
	"slices"
	"time"

	grpcstatus "google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func pollEnrolledLinuxDevicePolicy(context.Context, string, v1.RoutedReceiptServiceClient, domain.NodeRecoveryScope,
	string, domain.PolicyPreparationAdmission, []string, ed25519.PrivateKey, *enrolledPolicyProof, *enrolledPolicyProof,
) {
}

func enrolledInventoryCollectorConfig(directory string, platform v1.NodeEnrollmentPlatform, raw json.RawMessage) (json.RawMessage, error) {
	if platform != v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_OPNSENSE {
		return nativeInventoryInspectionConfig(raw)
	}
	var profile struct {
		ForwardingProbes []opnsense.MeshOriginProbe `json:"forwardingProbes"`
	}
	path := filepath.Join(directory, "route-executor.json")
	var collector agent.OPNsenseInventoryCollector
	if err := decodeInventoryCollector(raw, &collector); err != nil {
		return nil, err
	}
	if privateEnrolledPolicySettings(directory, path) && readAuthorizeInput(path, &profile, 128<<10) == nil && len(profile.ForwardingProbes) != 0 {
		collector.ForwardingProbes = profile.ForwardingProbes
	}
	path = filepath.Join(directory, enrolledOPNsensePreparationFile)
	var prepared domain.OPNsensePolicyPreparation
	if privateEnrolledPolicySettings(directory, path) && readAuthorizeInput(path, &prepared, domain.EnrolledPolicyAssignmentLimit) == nil {
		collector.PreparedPolicy = &prepared
	}
	return json.Marshal(collector)
}

func enrolledPolicyExecutor(platform domain.NodeEnrollmentPlatform, scope domain.NodeRecoveryScope, options enrolledPolicyConfig, key ed25519.PrivateKey) (policyPreparationExecutor, enrolledTargetPreflight, error) {
	if platform != domain.NodeEnrollmentOPNsense || options.OpenWrtLease != nil || options.OpenWrtModel != nil || options.OpenWrtManagement != nil ||
		len(options.OpenWrtRouteLeases) != 0 || options.OPNsenseModel == nil {
		return nil, nil, errEnrolledPolicyConfig
	}
	model := *options.OPNsenseModel
	if model.TenantID != "" && model.TenantID != scope.TenantID || model.NodeID != "" && model.NodeID != scope.NodeID ||
		model.NamespaceID != "" && model.NamespaceID != scope.NamespaceID {
		return nil, nil, errEnrolledPolicyConfig
	}
	model.TenantID, model.NodeID, model.NamespaceID = scope.TenantID, scope.NodeID, scope.NamespaceID
	destinations, err := model.Scope.Canonical()
	if err != nil {
		return nil, nil, errEnrolledPolicyConfig
	}
	model.Scope = destinations
	prepare := func(ctx context.Context, job domain.PolicyPreparationJob, resolved domain.ResolvedPolicy) ([]byte, string) {
		if input := job.OPNsenseMesh; input != nil {
			if input.PolicyRevision == 0 {
				if options.OPNsenseManagement == nil {
					return nil, "unsupported-capability"
				}
				_, candidate, err := compiler.ProjectInitialOPNsenseMesh(job)
				if err != nil || !localOPNsensePreparationModel(model, candidate.Model) {
					return nil, "unsupported-capability"
				}
				facts, err := agent.PrepareInitialOPNsenseMesh(ctx, job, *options.OPNsenseManagement, key)
				return encodeEnrolledOPNsenseMeshPreparation(facts, err)
			}
			program := input.Prior.Program
			if probe := input.Probe; probe != nil {
				var exits []domain.OPNsensePolicyEgress
				for _, exit := range model.Egresses {
					if probe.MatchesEgress(exit) {
						exits = append(exits, exit)
					}
				}
				if len(exits) != 1 {
					return nil, "unsupported-capability"
				}
				var err error
				program, err = compiler.OPNsenseMeshProbeProgram(program, *probe, exits[0])
				if err != nil {
					return nil, "unsupported-capability"
				}
			}
			if len(input.WithdrawSources) != 0 {
				var err error
				program, err = compiler.OPNsenseMeshWithdrawalProgram(program, input.WithdrawSources)
				if err != nil {
					return nil, "unsupported-capability"
				}
			}
			program, err := compiler.BindOPNsenseMeshDNS(program, input.DNS)
			if err != nil {
				return nil, "unsupported-capability"
			}
			if options.OPNsenseManagement == nil || !localOPNsensePreparationModel(model, program.Model) {
				return nil, "unsupported-capability"
			}
			facts, err := agent.PrepareOPNsenseMeshSuccessor(ctx, *input, program, *options.OPNsenseManagement, key)
			return encodeEnrolledOPNsenseMeshPreparation(facts, err)
		}
		projection, err := compiler.DecodeDevicePolicyPreparation(job)
		if err != nil || projection.Scope != scope || projection.OPNsense == nil || !localOPNsensePreparationModel(model, projection.OPNsense.Model) {
			return nil, "unsupported-capability"
		}
		if basis := projection.OPNsense.Continuation; basis != nil {
			if options.OPNsenseManagement == nil {
				return nil, "unsupported-capability"
			}
			local, err := compiler.PFContinuationLocalProgram(projection, resolved)
			if err != nil {
				return nil, "native-preflight-failed"
			}
			fresh, err := agent.PrepareOPNsensePFContinuation(ctx, scope, *basis, local, *options.OPNsenseManagement, key)
			return encodeEnrolledOPNsenseMeshPreparation(fresh, err)
		}
		facts, err := agent.PrepareOPNsenseDevicePolicy(ctx, resolved, *projection.OPNsense, job.BaseRevision != 0)
		if err != nil {
			return nil, "native-preflight-failed"
		}
		capability := compiler.OPNsensePolicyCapabilities{SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema, Preparation: facts}
		if options.OPNsenseManagement != nil {
			dataDevices := make(map[string]bool)
			for _, source := range model.Sources {
				dataDevices[source.Device] = true
			}
			for _, exit := range model.Egresses {
				dataDevices[exit.Gateway.Device] = true
			}
			if agent.VerifyOPNsenseRecoveryWatch() != nil {
				return nil, "native-preflight-failed"
			}
			if _, err := opnsense.ObserveManagementPath(ctx, *options.OPNsenseManagement, dataDevices); err != nil {
				return nil, "native-preflight-failed"
			}
			capability.EnrolledExecutionVerified = true
		}
		raw, err := json.Marshal(capability)
		if err != nil {
			return nil, "native-preflight-failed"
		}
		return raw, ""
	}
	verify := func(ctx context.Context, challenge domain.DevicePolicyTargetChallenge, key ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error) {
		return agent.ReportableOPNsenseDevicePolicyTarget(ctx, challenge, model, key)
	}
	return prepare, verify, nil
}

func encodeEnrolledOPNsenseMeshPreparation(facts domain.OPNsensePolicyPreparation, err error) ([]byte, string) {
	if errors.Is(err, agent.ErrJournalBusy) {
		return nil, retryPolicyPreparation
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "node OPNsense mesh preflight failed:", err)
		return nil, opnsensePolicyPreparationFailure(err)
	}
	raw, err := json.Marshal(compiler.OPNsensePolicyCapabilities{SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema,
		Preparation: facts, EnrolledExecutionVerified: true})
	if err != nil {
		return nil, "native-preflight-failed"
	}
	return raw, ""
}

func opnsensePolicyPreparationFailure(err error) string {
	var missing domain.ResolverForwardingFailure
	if errors.As(err, &missing) {
		return missing.Code()
	}
	return "native-preflight-failed"
}

func pollEnrolledPolicyInstallation(ctx context.Context, client v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	admission domain.PolicyPreparationAdmission, options enrolledPolicyConfig, key ed25519.PrivateKey, status *enrolledPolicyInstallStatus,
) {
	if options.OPNsenseManagement == nil || options.OPNsenseModel == nil || admission.Platform != domain.NodeEnrollmentOPNsense {
		return
	}
	runner := opnsensePolicyRunner{authority: admission.Authority.ID, management: *options.OPNsenseManagement, key: key,
		signer: domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}, receiver: client}
	model := *options.OPNsenseModel
	model.TenantID, model.NodeID, model.NamespaceID = scope.TenantID, scope.NodeID, scope.NamespaceID
	canonical, err := model.Scope.Canonical()
	if err != nil {
		return
	}
	model.Scope = canonical
	read := func(ctx context.Context, operation string) (*etcd.EnrolledOPNsensePolicyAssignment, error) {
		deadline, stop := context.WithTimeout(ctx, 6*time.Second)
		defer stop()
		reply, err := client.PollEnrolledDevicePolicyInstall(deadline, &v1.PollEnrolledDevicePolicyInstallRequest{
			ResourceId: options.ResourceID, OperationId: operation})
		if err != nil || len(reply.GetAssignment()) == 0 {
			return nil, err
		}
		return readEnrolledOPNsensePolicyAssignment(reply.GetAssignment(), options.ResourceID, operation, model, admission.Authority, runner.signer)
	}
	initial, err := read(ctx, "")
	if err != nil {
		code := "assignment: " + grpcstatus.Code(err).String()
		if ctx.Err() == nil && code != status.lastError {
			status.lastError = code
			fmt.Fprintln(os.Stderr, "node OPNsense policy assignment unavailable:", code)
		}
		return
	}
	if initial == nil {
		return
	}
	p := initial.Permit
	if status.operation != p.OperationID {
		*status = enrolledPolicyInstallStatus{operation: p.OperationID}
	}
	if initial.Receipt != nil && time.Now().Before(status.nextObservation) {
		return
	}
	fetch := func(ctx context.Context) (etcd.ConfirmedOPNsenseAssignment, error) {
		latest, err := read(ctx, p.OperationID)
		if err != nil || latest == nil || !reflect.DeepEqual(initial, latest) {
			return etcd.ConfirmedOPNsenseAssignment{}, etcd.ErrOPNsensePermit
		}
		out := etcd.ConfirmedOPNsenseAssignment{OPNsenseAssignment: etcd.OPNsenseAssignment{
			Permit: latest.Permit, Artifact: latest.Artifact, UnconfirmedInitial: latest.UnconfirmedInitial}}
		if latest.Receipt != nil {
			out.Receipt = *latest.Receipt
		}
		return out, nil
	}
	if initial.Receipt != nil {
		_, err = runner.observe(ctx, fetch)
		status.nextObservation = time.Now().Add(10 * time.Second)
	} else {
		req := etcd.OPNsensePlanRequest{NodeRecoveryScope: scope, OperationID: p.OperationID, NodeFence: p.NodeFence,
			ExpectedCurrentRevision: p.ExpectedCurrentRevision, Leases: p.Leases}
		err = runner.install(ctx, req, func(ctx context.Context) (etcd.OPNsenseAssignment, error) {
			out, err := fetch(ctx)
			return out.OPNsenseAssignment, err
		})
	}
	if err == nil {
		status.lastError = ""
	} else if ctx.Err() == nil && err.Error() != status.lastError {
		status.lastError = err.Error()
		fmt.Fprintln(os.Stderr, "node OPNsense policy installation or readback pending:", err)
	}
}

func readEnrolledOPNsensePolicyAssignment(wire []byte, resource, operation string, model domain.OPNsensePolicyModel,
	authority domain.IdentityAuthority, signer domain.NodeRecoverySigner,
) (*etcd.EnrolledOPNsensePolicyAssignment, error) {
	var reply etcd.EnrolledOPNsensePolicyAssignment
	if len(wire) > domain.EnrolledPolicyAssignmentLimit || json.Unmarshal(wire, &reply) != nil {
		return nil, etcd.ErrOPNsensePermit
	}
	p, artifact := reply.Permit, reply.Artifact
	if p.NodeRecoveryScope != signer.Scope || p.AuthorityEpoch != authority.Epoch || p.AuthorityGeneration != authority.Generation ||
		p.ReleaseResourceID != resource || p.OperationID == "" || operation != "" && p.OperationID != operation || p.NodeFence == 0 ||
		p.TargetRevision <= p.ExpectedCurrentRevision || artifact.Inputs.CompilerVersion != compiler.OPNsensePolicyReleaseCompiler ||
		compiler.VerifyOPNsenseNodeArtifact(artifact, p.TenantID, p.NodeID, p.NamespaceID, p.PlanHash) != nil || artifact.Plan.Policy == nil {
		return nil, etcd.ErrOPNsensePermit
	}
	requested := artifact.Plan.Policy.Program.Model
	if removal := artifact.Plan.Policy.Removal; removal != nil {
		requested = removal.Predecessor.Model
	}
	lease := domain.OPNsenseRuleLease{UUID: model.Lease.AnchorUUID, Lease: model.Lease.ID}
	if len(p.Leases) != 1 || lease != p.Leases[0] || !localOPNsensePreparationModel(model, requested) {
		return nil, etcd.ErrOPNsensePermit
	}
	if reply.Receipt == nil {
		expires, err := time.Parse(time.RFC3339, p.ExpiresAt)
		if err != nil || !time.Now().Before(expires) {
			return nil, etcd.ErrOPNsensePermit
		}
	} else if reply.UnconfirmedInitial || !reflect.DeepEqual(reply.Receipt.Installation.Permit, p) || reply.Receipt.Verify(authority.ID, signer) != nil {
		return nil, domain.ErrOPNsenseReceipt
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(canonical, wire) {
		return nil, etcd.ErrOPNsensePermit
	}
	return &reply, nil
}

func localOPNsensePreparationModel(local, requested domain.OPNsensePolicyModel) bool {
	if local.TenantID != requested.TenantID || local.NodeID != requested.NodeID || local.NamespaceID != requested.NamespaceID ||
		local.SystemVersion != requested.SystemVersion || local.Lease != requested.Lease || !reflect.DeepEqual(local.Scope, requested.Scope) {
		return false
	}
	if requested.DNSResolver != nil && !reflect.DeepEqual(local.DNSResolver, requested.DNSResolver) {
		return false
	}
	for _, source := range requested.Sources {
		if !slices.ContainsFunc(local.Sources, func(known domain.OPNsensePolicySource) bool {
			return known.Device == source.Device && known.InterfaceKey == source.InterfaceKey && known.Source == source.Source
		}) {
			return false
		}
	}
	for _, exit := range requested.Egresses {
		if !slices.Contains(local.Egresses, exit) {
			return false
		}
	}
	return true
}
