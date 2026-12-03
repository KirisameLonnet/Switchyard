//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

var ErrGatewayPreparation = errors.New("OPNsense native gateway batch preflight failed")

// GatewayPreparation records the model and syntax checks for a proposed
// gateway-only edit. Activation also requires live ACL, path and state checks.
type GatewayPreparation struct {
	ActiveRulesDigest string `json:"activeRulesSha256"`
	OriginalDigest    string `json:"originalRulesSha256"`
	CandidateDigest   string `json:"candidateRulesSha256"`
}

func PrepareGatewayBatch(ctx context.Context, rules []domain.OPNsenseRuleEvidence) (GatewayPreparation, error) {
	var empty GatewayPreparation
	if ctx == nil || len(rules) == 0 || len(rules) > maxScopedGateways {
		return empty, ErrGatewayPreparation
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		return empty, err
	}
	activeDigest := hashObservation(active.expanded)
	changes := make([]gatewayChange, 0, len(rules))
	seen := make(map[string]bool, len(rules))
	for _, proof := range rules {
		rule := proof.Rule
		if !proof.Valid() || seen[rule.UUID] || proof.PFRulesDigest != activeDigest {
			return empty, ErrScopedRule
		}
		position, digest := selectActiveRule(active.root, rule)
		_, expandedDigest := selectActiveRule(active.expanded, rule)
		if position != proof.PFRulePosition || digest != proof.PFRuleDigest || digest != expandedDigest {
			return empty, ErrScopedRule
		}
		changes = append(changes, gatewayChange{UUID: rule.UUID, Lease: rule.Lease, Digest: rule.ModelDigest,
			Previous: rule.CurrentGateway.Name, Next: rule.TargetGateway.Name, OutInterface: rule.TargetGateway.InterfaceKey,
			NextHop: rule.TargetGateway.NextHop.String()})
		seen[rule.UUID] = true
	}
	request, err := json.Marshal(changes)
	if err != nil || verifyGatewayModel(ctx, request, rules) != nil {
		return empty, ErrGatewayPreparation
	}
	original, err := readGeneratedRules()
	if err != nil {
		return empty, ErrGatewayPreparation
	}
	candidate, ok := candidateGatewayRules(original, rules)
	if !ok {
		return empty, ErrGatewayPreparation
	}
	if _, err = queryInput(ctx, bytes.NewReader(candidate), "/sbin/pfctl", "-nf", "-"); err != nil {
		return empty, ErrGatewayPreparation
	}
	current, err := readGeneratedRules()
	if err != nil || !bytes.Equal(current, original) || verifyGatewayModel(ctx, request, rules) != nil {
		return empty, ErrGatewayPreparation
	}
	checkActive, err := observeActiveRuleSet(ctx)
	if err != nil || !checkActive.sameRules(active) {
		return empty, ErrScopedRule
	}
	return GatewayPreparation{ActiveRulesDigest: activeDigest, OriginalDigest: hashObservation(string(original)),
		CandidateDigest: hashObservation(string(candidate))}, nil
}

func verifyGatewayModel(ctx context.Context, request []byte, rules []domain.OPNsenseRuleEvidence) error {
	raw, err := queryInput(ctx, bytes.NewReader(scopedFilterScript), "/usr/local/bin/php", "-f", "/dev/stdin", "--", "prepare-batch", string(request))
	if err != nil {
		return ErrGatewayPreparation
	}
	var reply struct {
		Status       string                      `json:"status"`
		Observations []domain.OPNsenseFilterRule `json:"observations"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF || reply.Status != "prepared" || len(reply.Observations) != len(rules) {
		return ErrGatewayPreparation
	}
	for i, rule := range rules {
		if reply.Observations[i] != rule.Rule {
			return ErrGatewayPreparation
		}
	}
	return nil
}

func readGeneratedRules() ([]byte, error) {
	const limit = 4 << 20
	fd, err := unix.Open("/tmp/rules.debug", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "rules.debug")
	defer file.Close()
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Uid != 0 || info.Mode&0022 != 0 ||
		info.Nlink != 1 || info.Size < 1 || info.Size > limit {
		return nil, ErrGatewayPreparation
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) != info.Size {
		return nil, ErrGatewayPreparation
	}
	return raw, nil
}
