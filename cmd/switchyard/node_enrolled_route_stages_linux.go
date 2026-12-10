//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/openwrt"
)

type enrolledRouteProfile struct {
	agent.RoutedExecutor
	ForwardingProbes []agent.LinuxForwardingProbe            `json:"forwardingProbes,omitempty"`
	DevicePolicy     *compiler.LinuxDevicePolicyCapabilities `json:"devicePolicy,omitempty"`
	MeshUplinks      []domain.LinuxMeshUplink                `json:"meshUplinks,omitempty"`
	MeshNFTVersion   string                                  `json:"meshNftVersion,omitempty"`
	// WGPortal optionally names peers from a read-only wg-portal source. Only
	// the base URL and the credentials file path are stored here; the token
	// stays in the separate private file.
	WGPortal *inventory.WGPortalSource `json:"wgPortal,omitempty"`
}

func pollEnrolledLinuxDevicePolicy(ctx context.Context, directory string, client v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	resource string, admission domain.PolicyPreparationAdmission, clientInterfaces []string, key ed25519.PrivateKey,
	initial, policy *enrolledPolicyProof,
) {
	profile, profileErr := readEnrolledRouteProfile(directory)
	configured := profileErr == nil && profile != nil && profile.DevicePolicy != nil
	pollNodePolicyTarget(ctx, client, scope, resource, &admission, key,
		func(ctx context.Context, challenge domain.DevicePolicyTargetChallenge, key ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error) {
			if !configured {
				return domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{Challenge: challenge, ObservedAt: time.Now().UTC(), FailureCode: "unsupported"}, key)
			}
			return profile.ProveLinuxDevicePolicyTarget(ctx, challenge, *profile.DevicePolicy, clientInterfaces, key)
		}, initial)
	if !configured {
		return
	}
	pollEnrolledPolicyJob(ctx, client, scope, resource, admission, key, policy,
		func(ctx context.Context, job domain.PolicyPreparationJob, _ domain.ResolvedPolicy) ([]byte, string) {
			var prior domain.RouteStageCurrent
			var err error
			if job.BaseRevision != 0 {
				prior, err = discoverNodeRouteStage(ctx, client, scope, string(compiler.RoutePlatformLinux), domain.ActivateIngress)
				if err != nil {
					slog.Warn("read Linux device policy predecessor", "error", err)
					return nil, "native-preflight-failed"
				}
			}
			data, err := profile.PrepareLinuxDevicePolicy(ctx, job, prior, key)
			if err != nil {
				slog.Warn("prepare Linux device policy", "error", err)
				return nil, "native-preflight-failed"
			}
			return data, ""
		})
	read, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	_, _ = client.PollEnrolledDevicePolicyInstall(read, &v1.PollEnrolledDevicePolicyInstallRequest{ResourceId: resource})
}

func readEnrolledRouteProfile(directory string) (*enrolledRouteProfile, error) {
	path := filepath.Join(directory, "route-executor.json")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var profile enrolledRouteProfile
	if !privateEnrolledPolicySettings(directory, path) || readAuthorizeInput(path, &profile, 128<<10) != nil {
		return nil, domain.ErrRouteStagePermit
	}
	return &profile, nil
}

func enrolledInventoryCollectorConfig(directory string, platform v1.NodeEnrollmentPlatform, raw json.RawMessage) (json.RawMessage, error) {
	if platform == v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_OPENWRT {
		raw, err := nativeInventoryInspectionConfig(raw)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(directory, enrolledOpenWrtPreparationFile)
		var prepared domain.OpenWrtPolicyPreparation
		if !privateEnrolledPolicySettings(directory, path) ||
			readAuthorizeInput(path, &prepared, domain.EnrolledPolicyAssignmentLimit) != nil {
			return raw, nil
		}
		var config openWrtInventoryConfig
		if err := decodeInventoryCollector(raw, &config); err != nil {
			return nil, err
		}
		config.PreparedPolicy = &prepared
		return json.Marshal(config)
	}
	if platform != v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_LINUX {
		return nativeInventoryInspectionConfig(raw)
	}
	profile, err := readEnrolledRouteProfile(directory)
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return nativeInventoryInspectionConfig(raw)
	}
	var collector agent.LinuxInventoryCollector
	if err := decodeInventoryCollector(raw, &collector); err != nil {
		return nil, err
	}
	collector.ForwardingProbes = profile.ForwardingProbes
	collector.WGPortal = profile.WGPortal
	if profile.MeshRoutePool != nil {
		tables := []string{profile.Leases.Prerouting.Table}
		if profile.Leases.Forwarding.Table != profile.Leases.Prerouting.Table {
			tables = append(tables, profile.Leases.Forwarding.Table)
		}
		collector.MeshForwarding = &agent.LinuxMeshForwarding{Tables: tables, Pool: *profile.MeshRoutePool}
		if len(profile.MeshUplinks) != 0 {
			collector.MeshDeployment = &agent.LinuxInventoryMeshDeployment{NFTPath: profile.NFTPath, NFTVersion: profile.MeshNFTVersion,
				Leases: profile.Leases, Uplinks: profile.MeshUplinks}
		}
	}
	raw, err = json.Marshal(collector)
	if err != nil {
		return nil, err
	}
	return nativeInventoryInspectionConfig(raw)
}

func enrolledRouteStageConfig(ctx context.Context, directory string, state localEnrollmentState, credential *v1.NodeCredential,
	scope domain.NodeRecoveryScope,
) (nodeStageFollowConfig, bool) {
	if state.Platform == string(domain.NodeEnrollmentOpenWrt) && scope.NamespaceID == "root" {
		return openWrtRouteStageFollowConfig(scope, func(ctx context.Context) (openwrt.ManagementPath, error) {
			census, err := openwrt.ReadInventory(ctx)
			if err != nil {
				return openwrt.ManagementPath{}, err
			}
			links, err := enrolledOpenWrtLinks(census)
			if err != nil {
				return openwrt.ManagementPath{}, err
			}
			return discoverEnrolledManagement(ctx, state, credential, links)
		}), true
	}
	if state.Platform != string(domain.NodeEnrollmentLinux) {
		return nodeStageFollowConfig{}, false
	}
	profile, err := readEnrolledRouteProfile(directory)
	if err != nil || profile == nil {
		return nodeStageFollowConfig{}, false
	}
	return linuxRouteStageFollowConfig(scope, profile.RoutedExecutor), true
}

func openWrtRouteStageFollowConfig(scope domain.NodeRecoveryScope,
	managementPath func(context.Context) (openwrt.ManagementPath, error),
) nodeStageFollowConfig {
	result := nodeStageFollowConfig{scope: scope, platform: string(compiler.RoutePlatformOpenWrt)}
	result.retirePeer = func(ctx context.Context, client v1.RoutedReceiptServiceClient, key ed25519.PrivateKey) (bool, error) {
		return followOpenWrtPFRetirement(ctx, client, scope, managementPath, key)
	}
	// The coordinator issues activation only while the signed preparations
	// are current. Pick up that permit before spending its time on another
	// round of readiness measurements.
	result.handlers = append(result.handlers, nodeStageHandler{stage: domain.ActivateIngress,
		prepare: func(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
			authorize func(context.Context) ([]byte, error),
		) (domain.SignedRouteStageReceipt, error) {
			management, err := managementPath(ctx)
			if err == nil {
				var proof domain.SignedRouteStageReceipt
				proof, err = agent.ActivateOpenWrtRouteIngress(ctx, management, permit, key, authorize)
				if err == nil {
					return proof, nil
				}
			} else {
				err = errors.Join(openwrt.ErrManagementPath, err)
			}
			if errors.Is(ctx.Err(), context.Canceled) {
				return domain.SignedRouteStageReceipt{}, err
			}
			failure, signErr := agent.SignOpenWrtActivationFailure(permit, key, err)
			return failure, errors.Join(err, signErr)
		},
		observe: func(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
			authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
		) (domain.SignedRouteStageObservation, error) {
			management, err := managementPath(ctx)
			if err != nil {
				return domain.SignedRouteStageObservation{}, err
			}
			return agent.RefreshOpenWrtRouteActivation(ctx, management, permit, key, authorize)
		},
	})
	// The three readiness stages share one native measurement. Finalizing and
	// recording them as one burst keeps every signed observation inside the
	// 30s readiness lifetime ahead of the 27s withdrawal activation floor;
	// three sequential handler chains spent ~3.0-3.6s after the measurement,
	// which is the whole margin.
	var readiness agent.OpenWrtReadinessSample
	result.readinessBurst = func(ctx context.Context, receiver v1.RoutedReceiptServiceClient, config nodeStageFollowConfig,
		key ed25519.PrivateKey, reportFailure reportNodeStageFailure,
		last map[domain.NativeStage]nodeStageEvent, encoder *json.Encoder,
	) error {
		emit := func(stage domain.NativeStage, event nodeStageEvent) error {
			if event == last[stage] {
				return nil
			}
			if event.State == "unavailable" && event.reason != "" {
				log.Printf("route stage unavailable: platform=%s stage=%s operation=%s reason=%s", config.platform, event.Stage, event.OperationID, event.reason)
			}
			if err := encoder.Encode(event); err != nil {
				return err
			}
			last[stage] = event
			return nil
		}
		var permits []domain.RouteStagePermit
		var order []domain.NativeStage
		for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
			timeout := 7 * time.Second
			if stage == domain.PrepareReturn {
				// This proof checks native forwarding and the upstream return
				// receipts in the same attempt.
				timeout = 14 * time.Second
			}
			phase, cancel := context.WithTimeout(ctx, timeout)
			current, err := discoverNodeRouteStage(phase, receiver, config.scope, config.platform, stage)
			cancel()
			if err != nil {
				event := nodeStageEvent{Stage: stage, State: "unavailable", reason: err.Error()}
				if status.Code(err) == codes.NotFound {
					event.State = "awaiting-permit"
				}
				if err := emit(stage, event); err != nil {
					return err
				}
				continue
			}
			if !current.Recorded {
				// First confirmation of this attempt still prepares and records
				// the receipt; only recorded stages join the shared burst.
				phase, cancel := context.WithTimeout(ctx, timeout)
				err := reportNodeRouteStageReceipt(phase, receiver, current.Permit, io.Discard,
					func(ctx context.Context, authorize func(context.Context) ([]byte, error)) (domain.SignedRouteStageReceipt, error) {
						return agent.PrepareOpenWrtRouteStage(ctx, current.Permit, key, authorize)
					}, reportFailure)
				cancel()
				event := nodeStageEvent{Stage: stage, State: "confirmed", OperationID: current.Permit.OperationID}
				if err != nil {
					event.State, event.reason = "unavailable", err.Error()
				}
				if err := emit(stage, event); err != nil {
					return err
				}
				continue
			}
			permits = append(permits, current.Permit)
			order = append(order, stage)
		}
		if len(permits) == 0 {
			return nil
		}
		claim := func(ctx context.Context, proof domain.SignedRouteStageReceipt) ([]byte, error) {
			raw, err := json.Marshal(proof)
			if err != nil {
				return nil, err
			}
			reply, err := receiver.ClaimRouteStageObservation(ctx, &v1.ClaimRouteStageObservationRequest{SignedReceipt: raw})
			if err != nil {
				return nil, err
			}
			return reply.Artifact, nil
		}
		// Take or refresh the shared measurement once, then finalize every
		// recorded stage against that single sample. A hung controller
		// connection must not stall the follow loop, so Measure and the
		// record uploads each carry their own bounded phase like discover
		// and finalize already do.
		measure, cancelMeasure := context.WithTimeout(ctx, 7*time.Second)
		defer cancelMeasure()
		sample, err := readiness.Measure(measure, permits[0], key, claim)
		if err != nil {
			return err
		}
		finish, cancel := context.WithTimeout(ctx, 7*time.Second)
		defer cancel()
		observations, errs := agent.RefreshOpenWrtReadinessBurst(finish, permits, sample, key, claim)
		upload, cancelUpload := context.WithTimeout(ctx, 7*time.Second)
		defer cancelUpload()
		return recordNodeRouteStageBurstObservations(upload, receiver, order, permits, observations, errs, emit)
	}
	return result
}

// recordNodeRouteStageBurstObservations uploads the signed burst observations
// in order. One failed upload only removes that stage: it emits an
// unavailable event and the remaining keys still land, matching the
// per-handler isolation of the replaced sequential chain. The first upload
// error is returned after the whole loop.
func recordNodeRouteStageBurstObservations(ctx context.Context, receiver v1.RoutedReceiptServiceClient,
	order []domain.NativeStage, permits []domain.RouteStagePermit,
	observations []domain.SignedRouteStageObservation, errs []error,
	emit func(domain.NativeStage, nodeStageEvent) error,
) error {
	var firstErr error
	for i, observation := range observations {
		if errs[i] != nil {
			event := nodeStageEvent{Stage: order[i], OperationID: permits[i].OperationID, State: "unavailable", reason: errs[i].Error()}
			if err := emit(order[i], event); err != nil {
				return err
			}
			continue
		}
		if err := reportSignedNodeRouteStageObservation(ctx, receiver, io.Discard, observation); err != nil {
			event := nodeStageEvent{Stage: order[i], OperationID: permits[i].OperationID, State: "unavailable", reason: err.Error()}
			if err := emit(order[i], event); err != nil {
				return err
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := emit(order[i], nodeStageEvent{Stage: order[i], State: "observed", OperationID: observation.Observation.OperationID}); err != nil {
			return err
		}
	}
	return firstErr
}
