//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
)

type enrolledRouteProfile struct {
	agent.RoutedExecutor
	ForwardingProbes []agent.LinuxForwardingProbe `json:"forwardingProbes,omitempty"`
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
	}
	raw, err = json.Marshal(collector)
	if err != nil {
		return nil, err
	}
	return nativeInventoryInspectionConfig(raw)
}

func runEnrolledRouteStages(ctx context.Context, directory string) {
	last := make(map[domain.NativeStage]nodeStageEvent)
	encoder := json.NewEncoder(os.Stdout)
	for ctx.Err() == nil {
		pollEnrolledRouteStages(ctx, directory, last, encoder)
		waitRoutedRetry(ctx, 5*time.Second)
	}
}

func pollEnrolledRouteStages(ctx context.Context, directory string, last map[domain.NativeStage]nodeStageEvent, encoder *json.Encoder) {
	profile, err := readEnrolledRouteProfile(directory)
	if err != nil || profile == nil {
		return
	}
	state, err := loadEnrollmentState(directory)
	if err != nil {
		return
	}
	defer clear(state.TLSPrivateKey)
	defer clear(state.ReceiptPrivateKey)
	defer clear(state.NextTLSPrivateKey)
	credential := &v1.NodeCredential{}
	if state.Platform != string(domain.NodeEnrollmentLinux) || len(state.ReceiptPrivateKey) != ed25519.PrivateKeySize ||
		protojson.Unmarshal(state.Credential, credential) != nil || state.checkCredential(credential, state.TLSPrivateKey) != nil {
		return
	}
	connection, err := state.connect(credential)
	if err != nil {
		return
	}
	defer connection.Close()
	scope := domain.NodeRecoveryScope{TenantID: state.Tenant, NodeID: credential.GetNodeId(), NamespaceID: credential.GetNamespaceId()}
	config := linuxRouteStageFollowConfig(scope, profile.RoutedExecutor)
	_ = followNodeRouteStagePass(ctx, v1.NewRoutedReceiptServiceClient(connection), config, ed25519.PrivateKey(state.ReceiptPrivateKey), last, encoder)
}
