//go:build linux || freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func runEnrolledRouteStages(ctx context.Context, directory string) {
	last := make(map[domain.NativeStage]nodeStageEvent)
	encoder := json.NewEncoder(os.Stdout)
	for ctx.Err() == nil {
		pollEnrolledRouteStages(ctx, directory, last, encoder)
		waitRoutedRetry(ctx, domain.EnrolledRouteStagePollInterval)
	}
}

func pollEnrolledRouteStages(ctx context.Context, directory string, last map[domain.NativeStage]nodeStageEvent, encoder *json.Encoder) {
	state, err := loadEnrollmentState(directory)
	if err != nil {
		return
	}
	defer clear(state.TLSPrivateKey)
	defer clear(state.ReceiptPrivateKey)
	defer clear(state.NextTLSPrivateKey)
	credential := &v1.NodeCredential{}
	if len(state.ReceiptPrivateKey) != ed25519.PrivateKeySize ||
		protojson.Unmarshal(state.Credential, credential) != nil || state.checkCredential(credential, state.TLSPrivateKey) != nil {
		return
	}
	scope := domain.NodeRecoveryScope{TenantID: state.Tenant, NodeID: credential.GetNodeId(), NamespaceID: credential.GetNamespaceId()}
	config, ready := enrolledRouteStageConfig(ctx, directory, state, credential, scope)
	if !ready {
		return
	}
	connection, err := state.connect(credential)
	if err != nil {
		return
	}
	defer connection.Close()
	_ = followNodeRouteStagePass(ctx, v1.NewRoutedReceiptServiceClient(connection), config, ed25519.PrivateKey(state.ReceiptPrivateKey), last, encoder)
}
