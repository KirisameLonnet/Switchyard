//go:build linux || freebsd

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log"
	"os"
	"time"

	"google.golang.org/grpc/codes"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

// nodeStageOutput carries the agent's status lines. The service manager may
// leave stdout closed or revoked, and json.Encoder keeps its first write error
// forever; that would cut every later pass short before its state is recorded.
type nodeStageOutput struct {
	out    io.Writer
	failed bool
}

func (o *nodeStageOutput) Write(p []byte) (int, error) {
	_, err := o.out.Write(p)
	if err != nil && !o.failed {
		log.Printf("route stage status output unavailable: %v", err)
	}
	o.failed = err != nil
	return len(p), nil
}

func runEnrolledRouteStages(ctx context.Context, directory string) {
	last := make(map[domain.NativeStage]nodeStageEvent)
	encoder := json.NewEncoder(&nodeStageOutput{out: os.Stdout})
	var previousFallback codes.Code
	var denied time.Duration
	var replay nodeStageFailureReplay
	for ctx.Err() == nil {
		if !pollEnrolledRouteStages(ctx, directory, last, encoder, &previousFallback, &denied, &replay) {
			waitRoutedRetry(ctx, domain.EnrolledRouteStagePollInterval)
		}
	}
}

func pollEnrolledRouteStages(ctx context.Context, directory string, last map[domain.NativeStage]nodeStageEvent, encoder *json.Encoder, previousFallback *codes.Code, denied *time.Duration, replay *nodeStageFailureReplay) bool {
	state, err := loadEnrollmentState(directory)
	if err != nil {
		return false
	}
	defer clear(state.TLSPrivateKey)
	defer clear(state.ReceiptPrivateKey)
	defer clear(state.NextTLSPrivateKey)
	credential := &v1.NodeCredential{}
	if len(state.ReceiptPrivateKey) != ed25519.PrivateKeySize ||
		protojson.Unmarshal(state.Credential, credential) != nil || state.checkCredential(credential, state.TLSPrivateKey) != nil {
		return false
	}
	scope := domain.NodeRecoveryScope{TenantID: state.Tenant, NodeID: credential.GetNodeId(), NamespaceID: credential.GetNamespaceId()}
	config, ready := enrolledRouteStageConfig(ctx, directory, state, credential, scope)
	if !ready {
		return false
	}
	connection, err := state.connect(credential)
	if err != nil {
		return false
	}
	defer connection.Close()
	receiver := v1.NewRoutedReceiptServiceClient(connection)
	if err := followNodeRouteStagePass(ctx, receiver, config, ed25519.PrivateKey(state.ReceiptPrivateKey), last, encoder, replay); err != nil ||
		config.platform != "opnsense" {
		return false
	}
	if replay.wait(ctx) {
		return true
	}
	waitNodeRouteStage(ctx, receiver, scope, last, previousFallback, denied, domain.EnrolledRouteStagePollInterval)
	return true
}
