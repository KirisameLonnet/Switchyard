//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/openwrt"
)

type openWrtTargetCheckError struct {
	code  string
	cause error
}

func (e *openWrtTargetCheckError) Error() string { return e.code }
func (e *openWrtTargetCheckError) Unwrap() error { return e.cause }

func OpenWrtTargetCheckFailed(code string, err error) error {
	return &openWrtTargetCheckError{code: code, cause: err}
}

// SignOpenWrtTargetFailure records only a stage-specific, allowlisted reason.
func SignOpenWrtTargetFailure(challenge domain.DevicePolicyTargetChallenge, err error, key ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error) {
	code := domain.OpenWrtTargetCheckpoint
	var check *openWrtTargetCheckError
	switch {
	case errors.Is(err, openwrt.ErrPolicyTargetOccupied):
		code = "occupied"
	case errors.Is(err, inventory.ErrLocalRoutingChanged):
		code = domain.OpenWrtTargetChanged
	case errors.As(err, &check):
		code = check.code
	case errors.Is(err, openwrt.ErrChanged):
		code = domain.OpenWrtTargetChanged
	case errors.Is(err, openwrt.ErrManagementPath):
		code = domain.OpenWrtTargetManagement
	}
	summary := domain.OpenWrtTargetFailureSummary(code)
	slog.Info("OpenWrt device policy target check failed", "challenge", challenge.ID, "code", code, "summary", summary)
	return domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{Challenge: challenge,
		ObservedAt: time.Now().UTC(), FailureCode: code, FailureSummary: summary}, key)
}

func ReportableOpenWrtDevicePolicyTarget(ctx context.Context, challenge domain.DevicePolicyTargetChallenge, model compiler.OpenWrtPolicyModel,
	leases []domain.OpenWrtPolicyRouteLease, key ed25519.PrivateKey,
) (domain.SignedDevicePolicyTargetResult, error) {
	if !challenge.LiveAt(time.Now()) {
		return domain.SignedDevicePolicyTargetResult{}, domain.ErrDevicePolicyTargetProof
	}
	preparation, err := observeOpenWrtDevicePolicyTarget(ctx, challenge.Scope, model, leases)
	if err != nil {
		return SignOpenWrtTargetFailure(challenge, err, key)
	}
	raw, err := json.Marshal(preparation)
	if err != nil {
		return domain.SignedDevicePolicyTargetResult{}, err
	}
	if _, err := compiler.OpenWrtDevicePolicyTargetInputs(challenge, raw); err != nil {
		return SignOpenWrtTargetFailure(challenge, err, key)
	}
	result := domain.DevicePolicyTargetResult{Challenge: challenge, ObservedAt: time.Now().UTC(), OpenWrt: raw}
	return domain.SignDevicePolicyTargetResult(result, key)
}

func observeOpenWrtDevicePolicyTarget(ctx context.Context, scope domain.NodeRecoveryScope, model compiler.OpenWrtPolicyModel,
	leases []domain.OpenWrtPolicyRouteLease,
) (compiler.OpenWrtPolicyCapabilities, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	if ctx == nil || os.Geteuid() != 0 || !model.Lease.Valid() || model.Scope == nil || model.RemovalOf != "" ||
		scope.NamespaceID != "root" || len(leases) == 0 || len(leases) > compiler.MaxOpenWrtBootstrapLeases ||
		model.OwnerTenant != "" && model.OwnerTenant != scope.TenantID || model.NodeID != "" && model.NodeID != scope.NodeID ||
		model.NamespaceID != "" && model.NamespaceID != scope.NamespaceID {
		return empty, domain.ErrDevicePolicyTargetProof
	}
	model.OwnerTenant, model.NodeID, model.NamespaceID = scope.TenantID, scope.NodeID, scope.NamespaceID
	canonical, err := model.Scope.Canonical()
	if err != nil {
		return empty, err
	}
	model.Scope = &canonical
	if err := os.MkdirAll(openWrtFW4JournalDir, 0700); err != nil {
		return empty, err
	}
	journal, err := openNodeJournal(openWrtFW4JournalDir)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	for _, file := range []string{openWrtFW4Record, openWrtRoutedRecordName, openWrtPolicyRecordName} {
		_, err := os.Lstat(filepath.Join(openWrtFW4JournalDir, file))
		if err == nil {
			return empty, fmt.Errorf("%w: a previous local installation journal exists", openwrt.ErrPolicyTargetOccupied)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return empty, err
		}
	}
	var root unix.Stat_t
	if err := unix.Stat("/proc/1/ns/net", &root); err != nil {
		return empty, err
	}
	device, inode := uint64(root.Dev), root.Ino
	mask := leases[0].Path.Native.Mask
	verified := make([]compiler.OpenWrtPolicyLeaseWitness, 0, len(leases))
	// The declaration must be this node's measured value, never a constant: a
	// different kernel or firewall may accept less than the compiler ceiling.
	capacity, err := openwrt.MeasureOpenWrtDNSCapacity(ctx, "/usr/sbin/nft")
	if err != nil {
		return empty, errors.Join(domain.ErrDevicePolicyTargetProof, err)
	}
	model.Capacity = capacity
	result := compiler.OpenWrtPolicyCapabilities{SchemaVersion: compiler.OpenWrtPolicyCapabilitiesSchema}
	err = inventory.ObserveStableLocalRouting(ctx, func() error {
		anchor, marks, err := openwrt.ObserveBlankPolicyTarget(ctx, model.Lease, mask)
		if err != nil {
			return OpenWrtTargetCheckFailed(domain.OpenWrtTargetFirewall, err)
		}
		if err := bindBlankOpenWrtModel(&model, anchor); err != nil {
			return err
		}
		probe, err := compiler.CompileOpenWrtPolicyProgram(model.OwnerTenant, domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, model)
		if err != nil {
			return err
		}
		for _, row := range leases {
			path := &row.Path.Native
			if path.Mask != mask || path.Device != 0 && path.Device != device || path.Inode != 0 && path.Inode != inode {
				return OpenWrtTargetCheckFailed(domain.OpenWrtTargetRouteLease, openwrt.ErrRoutedLease)
			}
			path.Device, path.Inode = device, inode
			witness, err := openwrt.ObservePolicyTargetLease(ctx, row)
			if err != nil || !reflect.DeepEqual(witness.Forward, anchor.Forward) {
				return OpenWrtTargetCheckFailed(domain.OpenWrtTargetRouteLease, errors.Join(openwrt.ErrRoutedLease, err))
			}
			verified = append(verified, compiler.OpenWrtPolicyLeaseWitness{Lease: row, RoutingDigest: witness.RoutingDigest, ReplyDigest: witness.ReplyDigest})
		}
		candidate := domain.OpenWrtPolicyCandidate{NamespaceDevice: device, NamespaceInode: inode, Program: probe, Paths: []domain.OpenWrtPolicyRouteLease{}}
		preparation, err := openwrt.PreparePolicy(ctx, candidate)
		if err != nil {
			return OpenWrtTargetCheckFailed(domain.OpenWrtTargetFirewall, err)
		}
		if !compiler.NeutralOpenWrtPolicyDefinitions(model.Lease, preparation.OriginalDefinitions) {
			return fmt.Errorf("%w: declarations contain more than the neutral lease", openwrt.ErrPolicyTargetOccupied)
		}
		latest, latestMarks, err := openwrt.ObserveBlankPolicyTarget(ctx, model.Lease, mask)
		if err != nil || marks != latestMarks || !reflect.DeepEqual(anchor, latest) {
			return errors.Join(openwrt.ErrChanged, err)
		}
		result.Model, result.Preparation = model, preparation
		result.Bootstrap = &compiler.OpenWrtPolicyBootstrap{MarkSnapshot: marks, Leases: verified}
		return nil
	})
	if err != nil {
		return empty, err
	}
	return result, nil
}

func bindBlankOpenWrtModel(model *compiler.OpenWrtPolicyModel, anchor openwrt.PolicyAnchor) error {
	native := anchor.Forward.Native
	distribution := native.Distribution
	if distribution == "" {
		distribution = "OpenWrt"
	}
	for _, pair := range []struct {
		config *string
		read   string
	}{
		{&model.Distribution, distribution}, {&model.SystemVersion, native.Version}, {&model.Target, native.Target},
		{&model.NFTVersion, anchor.NFTVersion}, {&model.ForwardingBaseDigest, anchor.Forward.ActiveChainDigest},
		{&model.ClassifierBaseDigest, anchor.ClassifierDigest},
	} {
		if *pair.config != "" && *pair.config != pair.read {
			return openwrt.ErrChanged
		}
		*pair.config = pair.read
	}
	excluded := slices.Concat(model.Scope.InternalDestinations, model.Scope.ManagementDestinations)
	for _, local := range anchor.LocalDestinations {
		if slices.ContainsFunc(model.Scope.InternetDestinations, local.Overlaps) &&
			!domain.PrefixesCoverAddressRange(excluded, local.Addr(), domain.LastPrefixAddress(local)) {
			return domain.ErrDevicePolicyTargetProof
		}
	}
	return nil
}
