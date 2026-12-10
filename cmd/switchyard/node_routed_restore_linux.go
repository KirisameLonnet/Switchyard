//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

const (
	offlineRestoreAuthorityAttempts = 3
	offlineRestoreAuthorityTimeout  = 5 * time.Second
	offlineRestoreRetryDelay        = time.Second
)

// runNodeRoutedRestoreOffline is the boot-time entry point. It first probes
// the control plane with a bounded number of timeouts; only when the
// authority stays unreachable does it reinstall the last locally signed
// activation. A reachable control plane leaves all reconciliation to the
// normal follow-stages process.
func runNodeRoutedRestoreOffline(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-routed-restore-offline", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&signKey, "sign-key", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !configFile.set || !signKey.set {
		return errors.New("usage: switchyard node-routed-restore-offline --config FILE --sign-key FILE")
	}
	var config nodeLinuxReturnConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil {
		return domain.ErrRouteStagePermit
	}
	key, err := readLocalRoutedSigningKey(signKey.value)
	if err != nil {
		return err
	}
	defer clear(key)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	online, err := probeNodeRoutedAuthority(ctx, config.Authority, config.Scope, key)
	if err == nil && online {
		online = probeNodeRoutedReceiver(ctx, config.Receiver)
	}
	if err != nil {
		_ = json.NewEncoder(out).Encode(map[string]any{
			"schemaVersion": "switchyard.linux-offline-restore.v1", "state": "refused",
			"offlineRestore": false, "error": err.Error(),
		})
		return err
	}
	if online {
		return json.NewEncoder(out).Encode(map[string]any{
			"schemaVersion": "switchyard.linux-offline-restore.v1", "state": "online", "offlineRestore": false,
		})
	}
	result, restoreErr := config.RestoreLinuxOfflineActivation(ctx, config.Scope, key)
	if encodeErr := json.NewEncoder(out).Encode(result); encodeErr != nil {
		return encodeErr
	}
	return restoreErr
}

// probeNodeRoutedReceiver reports whether the Work receipt endpoint answers.
// A reachable authority with an unreachable receiver still cannot install or
// report a permit, so the boot restore must not be skipped in that case.
func probeNodeRoutedReceiver(ctx context.Context, config nodeReceiptEndpoint) bool {
	connection, err := openNodeReceiptConnection(config)
	if err != nil {
		return false
	}
	defer connection.Close()
	probe, cancel := context.WithTimeout(ctx, offlineRestoreAuthorityTimeout)
	defer cancel()
	_, err = v1.NewRoutedReceiptServiceClient(connection).CurrentRouteStage(probe,
		&v1.CurrentRouteStageRequest{Stage: string(domain.ActivateIngress)})
	return err == nil || status.Code(err) == codes.NotFound
}

// probeNodeRoutedAuthority reports whether the authority is reachable and
// recognises this node's local signing key. A key mismatch is fatal: the
// journal cannot have been signed by the configured control plane identity.
func probeNodeRoutedAuthority(ctx context.Context, config blockAuthorityConfig, scope domain.NodeRecoveryScope,
	key ed25519.PrivateKey,
) (bool, error) {
	for attempt := range offlineRestoreAuthorityAttempts {
		probe, cancel := context.WithTimeout(ctx, offlineRestoreAuthorityTimeout)
		authority, _, closeAuthority, err := openActiveNodeAuthority(probe, config)
		if err == nil {
			signer, signerErr := authority.RoutedReceiptSigner(probe, scope)
			closeAuthority()
			cancel()
			if signerErr == nil {
				if base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != signer.PublicKey {
					return false, domain.ErrRoutedReceipt
				}
				return true, nil
			}
			err = signerErr
		} else {
			cancel()
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if attempt+1 == offlineRestoreAuthorityAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(offlineRestoreRetryDelay):
		}
	}
	return false, nil
}
