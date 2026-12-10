//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
	"switchyard/internal/platform/opnsense"
)

type enrolledPolicyConfig struct {
	ResourceID         string                           `json:"resourceId"`
	OPNsenseModel      *domain.OPNsensePolicyModel      `json:"opnsenseModel,omitempty"`
	OPNsenseManagement *opnsense.ManagementPath         `json:"opnsenseManagement,omitempty"`
	OpenWrtLease       *domain.OpenWrtForwardLease      `json:"openWrtLease,omitempty"`
	OpenWrtModel       *compiler.OpenWrtPolicyModel     `json:"openWrtModel,omitempty"`
	OpenWrtManagement  *openwrt.ManagementPath          `json:"openWrtManagement,omitempty"`
	OpenWrtRouteLeases []domain.OpenWrtPolicyRouteLease `json:"openWrtRouteLeases,omitempty"`
}

type enrolledTargetPreflight func(context.Context, domain.DevicePolicyTargetChallenge, ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error)

type enrolledPolicyProof struct {
	task       []byte
	result     []byte
	reportCode codes.Code
}

func (p *enrolledPolicyProof) reuse(task []byte, run func() []byte) []byte {
	if !bytes.Equal(task, p.task) || len(p.result) == 0 {
		p.task, p.result = bytes.Clone(task), run()
		p.reportCode = codes.OK
	}
	return p.result
}

type enrolledPolicyInstallStatus struct {
	operation       string
	nextObservation time.Time
	lastError       string
}

const enrolledManualPolicyProfile = "device-policy.json"
const enrolledDerivedPolicyProfile = "device-policy.auto.json"
const enrolledOpenWrtPreparationFile = "openwrt-path-prepared.json"
const enrolledOPNsensePreparationFile = "opnsense-path-prepared.json"

// managementDestinationPrefixes keeps the local source and the endpoint out
// of blocked traffic. A loopback endpoint uses the same host address for
// both, so the duplicate prefix is dropped.
func managementDestinationPrefixes(source, endpoint netip.Addr) []netip.Prefix {
	prefixes := []netip.Prefix{netip.PrefixFrom(source, source.BitLen())}
	if prefix := netip.PrefixFrom(endpoint, endpoint.BitLen()); prefix != prefixes[0] {
		prefixes = append(prefixes, prefix)
	}
	return prefixes
}

func runEnrolledPolicyPreparation(ctx context.Context, directory string) {
	var initial, policy enrolledPolicyProof
	var install enrolledPolicyInstallStatus
	var allowedSettings [32]byte
	for ctx.Err() == nil {
		options, automatic, pending, err := readEnrolledPolicyProfile(directory)
		if err != nil {
			initial, policy = enrolledPolicyProof{}, enrolledPolicyProof{}
			install = enrolledPolicyInstallStatus{}
			waitRoutedRetry(ctx, 15*time.Second)
			continue
		}
		raw, _ := json.Marshal(options)
		settings := sha256.Sum256(raw)
		if settings != allowedSettings {
			allowedSettings = settings
			initial, policy = enrolledPolicyProof{}, enrolledPolicyProof{}
			install = enrolledPolicyInstallStatus{}
		}
		pollEnrolledPolicyPreparation(ctx, directory, options, automatic, pending, &initial, &policy, &install)
		waitRoutedRetry(ctx, 3*time.Second)
	}
}

func readEnrolledPolicyProfile(directory string) (enrolledPolicyConfig, bool, bool, error) {
	var options enrolledPolicyConfig
	for _, name := range []string{enrolledManualPolicyProfile, enrolledDerivedPolicyProfile} {
		path := filepath.Join(directory, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if !privateEnrolledPolicySettings(directory, path) || readAuthorizeInput(path, &options, 128<<10) != nil {
			return enrolledPolicyConfig{}, false, false, errEnrolledPolicyConfig
		}
		return options, name == enrolledDerivedPolicyProfile, false, nil
	}
	return options, true, true, nil
}

func privateEnrolledPolicySettings(directory, path string) bool {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return false
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode().Perm() != 0700 {
		return false
	}
	file, err := os.Lstat(path)
	if err != nil || !file.Mode().IsRegular() || file.Mode().Perm() != 0600 {
		return false
	}
	directoryOwner, directoryOK := directoryInfo.Sys().(*syscall.Stat_t)
	fileOwner, fileOK := file.Sys().(*syscall.Stat_t)
	uid := uint32(os.Geteuid())
	return directoryOK && fileOK && directoryOwner.Uid == uid && fileOwner.Uid == uid
}

func pollEnrolledPolicyPreparation(ctx context.Context, directory string, options enrolledPolicyConfig, automatic, pending bool,
	initial, policy *enrolledPolicyProof, install *enrolledPolicyInstallStatus,
) {
	state, err := loadEnrollmentState(directory)
	if err != nil {
		return
	}
	defer clear(state.TLSPrivateKey)
	defer clear(state.ReceiptPrivateKey)
	defer clear(state.NextTLSPrivateKey)
	credential := &v1.NodeCredential{}
	if protojson.Unmarshal(state.Credential, credential) != nil || state.checkCredential(credential, state.TLSPrivateKey) != nil ||
		len(state.ReceiptPrivateKey) != ed25519.PrivateKeySize {
		return
	}
	scope := domain.NodeRecoveryScope{TenantID: state.Tenant, NodeID: credential.GetNodeId(), NamespaceID: credential.GetNamespaceId()}
	if options.ResourceID == "" {
		options.ResourceID = domain.EnrolledPolicyTargetResourceID(scope)
	}
	if !domain.ValidPolicyPackageScope(scope.TenantID, options.ResourceID) || domain.IsManagedPolicyPackageID(options.ResourceID) {
		return
	}
	leaf, _ := pem.Decode([]byte(credential.GetCertificatePem()))
	if leaf == nil {
		return
	}
	fingerprint := sha256.Sum256(leaf.Bytes)
	admission := domain.PolicyPreparationAdmission{Authority: domain.IdentityAuthority{ID: credential.GetAuthorityId(),
		Epoch: credential.GetAuthorityEpoch(), Generation: credential.GetAuthorityGeneration()}, EnrollmentID: state.Enrollment,
		CertificateSHA256: hex.EncodeToString(fingerprint[:]), Platform: domain.NodeEnrollmentPlatform(state.Platform)}
	if !admission.ValidFor(scope) {
		return
	}
	if automatic && admission.Platform != domain.NodeEnrollmentLinux && !automaticEnrolledPolicySupported(admission.Platform) {
		return
	}
	connection, err := state.connect(credential)
	if err != nil {
		return
	}
	defer connection.Close()
	client := v1.NewRoutedReceiptServiceClient(connection)
	key := ed25519.PrivateKey(state.ReceiptPrivateKey)
	if admission.Platform == domain.NodeEnrollmentLinux {
		pollEnrolledLinuxDevicePolicy(ctx, directory, client, scope, options.ResourceID, admission, state.ClientInterfaces, key, initial, policy)
		return
	}
	if pending {
		pollNodePolicyTarget(ctx, client, scope, options.ResourceID, &admission, key,
			func(ctx context.Context, challenge domain.DevicePolicyTargetChallenge, key ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error) {
				return deriveEnrolledPolicyProfile(ctx, directory, state, credential, challenge, key)
			}, initial)
		return
	}
	if automatic && bindDerivedPolicyCredential(state, credential, &options) != nil {
		return
	}
	prepare, verifyTarget, err := enrolledPolicyExecutor(admission.Platform, scope, options, key)
	if err != nil {
		return
	}
	if verifyTarget != nil {
		pollNodePolicyTarget(ctx, client, scope, options.ResourceID, &admission, key, verifyTarget, initial)
	}
	defer pollEnrolledPolicyInstallation(ctx, client, scope, admission, options, key, install)
	if admission.Platform == domain.NodeEnrollmentOpenWrt || admission.Platform == domain.NodeEnrollmentOPNsense {
		execute := prepare
		prepare = func(ctx context.Context, job domain.PolicyPreparationJob, resolved domain.ResolvedPolicy) ([]byte, string) {
			raw, failure := execute(ctx, job, resolved)
			if failure == "" {
				rememberEnrolledMeshPreparation(directory, admission.Platform, raw)
			}
			return raw, failure
		}
	}
	pollEnrolledPolicyJob(ctx, client, scope, options.ResourceID, admission, key, policy, prepare)
}

func rememberEnrolledMeshPreparation(directory string, platform domain.NodeEnrollmentPlatform, raw []byte) {
	var path string
	var preparation any
	switch platform {
	case domain.NodeEnrollmentOpenWrt:
		var policy compiler.OpenWrtPolicyCapabilities
		if json.Unmarshal(raw, &policy) != nil || !policy.EnrolledExecutionVerified {
			return
		}
		path, preparation = enrolledOpenWrtPreparationFile, policy.Preparation
	case domain.NodeEnrollmentOPNsense:
		var policy compiler.OPNsensePolicyCapabilities
		if json.Unmarshal(raw, &policy) != nil || !policy.EnrolledExecutionVerified {
			return
		}
		path, preparation = enrolledOPNsensePreparationFile, policy.Preparation
	default:
		return
	}
	if err := storeEnrolledMeshPreparation(directory, path, preparation); err != nil {
		slog.Warn("save native topology preparation", "platform", platform, "error", err)
	}
}

func storeEnrolledMeshPreparation(directory, path string, preparation any) error {
	f, err := os.CreateTemp(directory, ".mesh-path-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(preparation)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(directory, path))
}

func pollEnrolledPolicyJob(ctx context.Context, client v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope,
	resource string, admission domain.PolicyPreparationAdmission, key ed25519.PrivateKey, policy *enrolledPolicyProof,
	prepare policyPreparationExecutor,
) {
	read, stop := context.WithTimeout(ctx, 6*time.Second)
	reply, err := client.PollPolicyPreparation(read, &v1.PollPolicyPreparationRequest{ResourceId: resource})
	stop()
	wire := reply.GetJob()
	if err != nil {
		return
	}
	if len(wire) == 0 {
		*policy = enrolledPolicyProof{}
		return
	}
	job, expires, valid := readPolicyPreparationJob(wire, scope, resource)
	if !valid || job.Admission == nil || *job.Admission != admission {
		return
	}
	proof := policy.reuse(wire, func() []byte { return preparePolicyJob(ctx, job, expires, key, prepare) })
	if len(proof) == 0 {
		return
	}
	report, stop := context.WithTimeout(ctx, 6*time.Second)
	_, _ = client.ReportPolicyPreparation(report, &v1.ReportPolicyPreparationRequest{SignedResult: proof})
	stop()
}

func storeDerivedPolicyProfile(directory string, options enrolledPolicyConfig) error {
	if _, err := os.Lstat(filepath.Join(directory, enrolledManualPolicyProfile)); !errors.Is(err, os.ErrNotExist) {
		return errEnrolledPolicyConfig
	}
	f, err := os.CreateTemp(directory, ".device-policy-auto-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(options); err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), filepath.Join(directory, enrolledDerivedPolicyProfile)); err != nil {
		return err
	}
	parent, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func pollNodePolicyTarget(ctx context.Context, client v1.RoutedReceiptServiceClient, scope domain.NodeRecoveryScope, resource string,
	admission *domain.PolicyPreparationAdmission, key ed25519.PrivateKey, verify enrolledTargetPreflight, cache *enrolledPolicyProof,
) {
	read, stop := context.WithTimeout(ctx, 6*time.Second)
	reply, err := client.PollDevicePolicyTarget(read, &v1.PollDevicePolicyTargetRequest{ResourceId: resource})
	stop()
	wire := reply.GetChallenge()
	if err != nil {
		return
	}
	if len(wire) == 0 {
		*cache = enrolledPolicyProof{}
		return
	}
	var challenge domain.DevicePolicyTargetChallenge
	if len(wire) > 8<<10 || json.Unmarshal(wire, &challenge) != nil ||
		challenge.Scope != scope || challenge.ResourceID != resource || !challenge.LiveAt(time.Now()) {
		return
	}
	if (challenge.Admission == nil) != (admission == nil) ||
		admission != nil && *challenge.Admission != *admission {
		return
	}
	canonical, err := json.Marshal(challenge)
	if err != nil || !bytes.Equal(wire, canonical) {
		return
	}
	result := cache.reuse(wire, func() []byte {
		deadline := time.Now().Add(45 * time.Second)
		if challenge.ExpiresAt.Before(deadline) {
			deadline = challenge.ExpiresAt
		}
		preflight, stop := context.WithDeadline(ctx, deadline)
		defer stop()
		signed, err := verify(preflight, challenge, key)
		if err != nil {
			return nil
		}
		raw, err := json.Marshal(signed)
		if err != nil || len(raw) > domain.DevicePolicyTargetProofLimit {
			return nil
		}
		return raw
	})
	if len(result) == 0 {
		return
	}
	report, stop := context.WithTimeout(ctx, 6*time.Second)
	_, err = client.ReportDevicePolicyTarget(report, &v1.ReportDevicePolicyTargetRequest{SignedResult: result})
	stop()
	code := status.Code(err)
	if code != codes.OK && code != cache.reportCode && ctx.Err() == nil {
		slog.Warn("device deployment verification report not accepted", "status", code.String())
	}
	cache.reportCode = code
}

var errEnrolledPolicyConfig = errors.New("invalid enrolled node policy settings")
