//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"switchyard/internal/domain"
)

//go:embed native/scoped_filter.php
var scopedFilterScript []byte

// ObserveScopedRule binds the ordered active PF rule to the vendor model and
// both gateway mappings. Equivalent samples across the two interfaces are
// required before publishing evidence.
func ObserveScopedRule(ctx context.Context, uuid, lease, target string) (domain.OPNsenseRuleEvidence, error) {
	var empty domain.OPNsenseRuleEvidence
	if ctx == nil || !domain.ValidOPNsenseRuleScope(uuid, lease, target) {
		return empty, errors.Join(ErrScopedRule, ErrScopedConfig)
	}
	model, err := observeRuleModel(ctx, uuid, lease, target)
	if err != nil {
		return empty, err
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		return empty, err
	}
	position, digest := selectActiveRule(active.root, model)
	_, expandedDigest := selectActiveRule(active.expanded, model)
	if position == 0 || expandedDigest != digest {
		return empty, active.mismatch()
	}
	checkModel, err := observeRuleModel(ctx, uuid, lease, target)
	if err != nil || checkModel != model {
		return empty, errors.Join(ErrScopedRule, ErrScopedConfig)
	}
	checkActive, err := observeActiveRuleSet(ctx)
	if err != nil {
		return empty, err
	}
	if !checkActive.sameRules(active) {
		return empty, checkActive.mismatch()
	}
	return domain.OPNsenseRuleEvidence{
		SchemaVersion: domain.OPNsenseRuleEvidenceSchema, SystemVersion: domain.OPNsenseScopedRuleVersion,
		Rule: model, PFRulePosition: position, PFRuleDigest: digest, PFRulesDigest: hashObservation(active.expanded),
	}, nil
}

func observeRuleModel(ctx context.Context, uuid, lease, target string) (domain.OPNsenseFilterRule, error) {
	var reply struct {
		Status      string                    `json:"status"`
		Observation domain.OPNsenseFilterRule `json:"observation"`
	}
	raw, err := queryInput(ctx, bytes.NewReader(scopedFilterScript), "/usr/local/bin/php", "-f", "/dev/stdin", "--", "observe", uuid, lease, target)
	if err != nil {
		return domain.OPNsenseFilterRule{}, errors.Join(ErrScopedRule, ErrScopedConfig)
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF || reply.Status != "observed" ||
		!reply.Observation.Valid() || reply.Observation.UUID != uuid || reply.Observation.Lease != lease || reply.Observation.TargetGateway.Name != target {
		return domain.OPNsenseFilterRule{}, errors.Join(ErrScopedRule, ErrScopedConfig)
	}
	return reply.Observation, nil
}

func observeActiveRuleSet(ctx context.Context) (activeRuleSet, error) {
	return readActivePF(func(args ...string) (string, string, error) {
		var stderr commandPrefix
		out, err := queryCommand(ctx, nil, &stderr, "/sbin/pfctl", args...)
		return out, string(stderr), err
	})
}
