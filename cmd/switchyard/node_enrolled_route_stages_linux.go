//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

type enrolledRouteProfile struct {
	agent.RoutedExecutor
	ForwardingProbes []agent.LinuxForwardingProbe            `json:"forwardingProbes,omitempty"`
	DevicePolicy     *compiler.LinuxDevicePolicyCapabilities `json:"devicePolicy,omitempty"`
	MeshUplinks      []domain.LinuxMeshUplink                `json:"meshUplinks,omitempty"`
	MeshNFTVersion   string                                  `json:"meshNftVersion,omitempty"`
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
	var readiness agent.OpenWrtReadinessSample
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
		result.handlers = append(result.handlers, nodeStageHandler{stage, agent.PrepareOpenWrtRouteStage, readiness.Refresh})
	}
	return result
}
