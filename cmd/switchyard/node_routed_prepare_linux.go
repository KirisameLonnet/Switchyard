//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"reflect"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
	"switchyard/internal/platform/linuxroute"
)

type nodeRoutedPreparationConfig struct {
	nodeRoutedPlanConfig
	agent.RoutedExecutor
}

type nodeRoutedPreparation struct {
	PlanHash  string                       `json:"planHash"`
	NodeFence uint64                       `json:"nodeFence"`
	Revision  uint64                       `json:"revision"`
	NFT       linuxnft.RoutedPreparation   `json:"nft"`
	Routes    linuxroute.RoutedObservation `json:"routes"`
}

func runNodeRoutedOperation(command string, args []string, out io.Writer) error {
	usage := "usage: switchyard " + command + " --config FILE"
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, signKey singleArgument
	flags.Var(&configFile, "config", "")
	if command == "node-routed-apply" {
		flags.Var(&signKey, "sign-key", "")
		usage += " [--sign-key FILE]"
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set {
		return errors.New(usage)
	}
	var config nodeRoutedPreparationConfig
	if !readRoutedNodeConfig(configFile.value, &config) || config.Authority.Intent.Root == "" {
		return errors.New("invalid private routed node configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	authority, client, closeAuthority, err := openActiveNodeAuthority(ctx, config.Authority)
	if err != nil {
		return err
	}
	defer closeAuthority()
	read := func(ctx context.Context) (etcd.RoutedAssignment, error) {
		return authority.ReadRoutedPlan(ctx, client, config.Authority.Intent.Root, config.Request)
	}
	if command == "node-routed-apply" {
		var privateKey ed25519.PrivateKey
		if signKey.set {
			scope := domain.NodeRecoveryScope{TenantID: config.Request.TenantID, NodeID: config.Request.NodeID, NamespaceID: config.Request.NamespaceID}
			privateKey, err = readRoutedSigningKey(ctx, authority, scope, signKey.value)
			if err != nil {
				return err
			}
			defer clear(privateKey)
		}
		result, err := config.ApplyRouted(ctx, func(ctx context.Context) (agent.RoutedAssignment, error) {
			assignment, err := read(ctx)
			return agent.RoutedAssignment{Permit: assignment.Permit, Program: assignment.Artifact.Plan.Program}, err
		})
		if err != nil {
			return err
		}
		if signKey.set {
			receipt, err := signRoutedReceipt(config.Authority.Recovery.AuthorityID, result, privateKey)
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(receipt)
		}
		return json.NewEncoder(out).Encode(result)
	}
	assignment, err := read(ctx)
	if err != nil {
		return err
	}
	program := assignment.Artifact.Plan.Program
	nft, err := linuxnft.PrepareRouted(ctx, config.NFTPath, config.Request.TenantID, config.Leases, program)
	if err != nil {
		return err
	}
	lease := config.Leases.Prerouting
	routes, err := linuxroute.InspectProgram(ctx, program, lease.Device, lease.Inode, config.ReturnTable)
	if err != nil {
		return err
	}
	current, err := read(ctx)
	if err != nil || !reflect.DeepEqual(current, assignment) {
		return etcd.ErrRoutedPermit
	}
	if err := linuxnft.ConfirmRoutedGeneration(ctx, config.Leases, nft.Generation); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(nodeRoutedPreparation{PlanHash: assignment.Permit.PlanHash,
		NodeFence: assignment.Permit.NodeFence, Revision: assignment.Permit.TargetRevision, NFT: nft, Routes: routes})
}

func readRoutedSigningKey(ctx context.Context, authority *etcd.NodeBlockAuthority, scope domain.NodeRecoveryScope, path string) (ed25519.PrivateKey, error) {
	signer, err := authority.RoutedReceiptSigner(ctx, scope)
	if err != nil {
		return nil, err
	}
	seed, err := readPrivateBootstrapFile(path, ed25519.SeedSize)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, domain.ErrRoutedReceipt
	}
	key := ed25519.NewKeyFromSeed(seed)
	if base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != signer.PublicKey {
		clear(key)
		return nil, domain.ErrRoutedReceipt
	}
	return key, nil
}

func signRoutedReceipt(authority string, result agent.RoutedReceipt, key ed25519.PrivateKey) (domain.SignedRoutedInstallation, error) {
	return domain.SignRoutedInstallation(domain.RoutedInstallation{
		SchemaVersion: domain.RoutedReceiptVersion, AuthorityID: authority, Permit: result.Permit,
		GuardDigest: result.GuardDigest, ClassifierDigest: result.ClassifierDigest, RouteDigest: result.RouteDigest,
	}, key)
}

func readRoutedNodeConfig(path string, config any) bool {
	var info unix.Stat_t
	file, err := openIntentFile(path)
	if err != nil {
		return false
	}
	defer file.Close()
	if unix.Fstat(int(file.Fd()), &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0077 != 0 ||
		info.Nlink != 1 || info.Uid != uint32(os.Geteuid()) {
		return false
	}
	const limit = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) > limit {
		return false
	}
	defer clear(raw)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(config) == nil && decoder.Decode(new(any)) == io.EOF
}
