//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"time"

	"switchyard/internal/domain"
)

func guardEnabled(protected bool) string {
	if protected {
		return "0"
	}
	return "1"
}

func observeRouteGuardModels(ctx context.Context, rules []domain.OPNsenseRuleEvidence, protected bool) ([]domain.OPNsenseFilterRule, error) {
	if ctx == nil || len(rules) == 0 || len(rules) > maxScopedGateways {
		return nil, ErrGatewayMutation
	}
	models := make([]domain.OPNsenseFilterRule, 0, len(rules))
	for _, entry := range rules {
		if !entry.Valid() {
			return nil, ErrGatewayMutation
		}
		expected := entry.Rule
		expected.CurrentGateway = expected.TargetGateway
		raw, err := queryInput(ctx, bytes.NewReader(scopedFilterScript), "/usr/local/bin/php", "-f", "/dev/stdin", "--",
			"observe-guard", expected.UUID, expected.Lease, expected.TargetGateway.Name, guardEnabled(protected))
		var reply struct {
			Status      string                    `json:"status"`
			Observation domain.OPNsenseFilterRule `json:"observation"`
		}
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err != nil || decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF || reply.Status != "observed" || reply.Observation != expected {
			return nil, ErrGatewayConflict
		}
		models = append(models, reply.Observation)
	}
	return models, nil
}

// ObserveRouteGuard verifies all model leaves, actual PF ordering, disabled
// pass absence and the independent explicit default deny. Unknown state
// cannot become a completed guard change.
func ObserveRouteGuard(ctx context.Context, rules []domain.OPNsenseRuleEvidence, ingresses []IngressIdentity, protected bool) (RouteGuardReadback, error) {
	var empty RouteGuardReadback
	state, err := ObserveRouteGuardTransition(ctx, rules, ingresses)
	if err != nil || state.ModelProtected != protected || state.Native.Protected != protected {
		return empty, errors.Join(ErrGatewayConflict, err)
	}
	return state.Native, nil
}

func ObserveRouteGuardTransition(ctx context.Context, rules []domain.OPNsenseRuleEvidence, ingresses []IngressIdentity) (RouteGuardTransition, error) {
	var empty RouteGuardTransition
	modelProtected := false
	models, err := observeRouteGuardModels(ctx, rules, modelProtected)
	if err != nil {
		modelProtected = true
		models, err = observeRouteGuardModels(ctx, rules, modelProtected)
	}
	if err != nil {
		return empty, err
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil || active.root != active.expanded {
		return empty, ErrGatewayMutation
	}
	protected := false
	unmanaged, ok := routeGuardUnmanaged(active.root, rules, protected)
	if !ok {
		protected = true
		unmanaged, ok = routeGuardUnmanaged(active.root, rules, protected)
	}
	if !ok {
		return empty, ErrGatewayConflict
	}
	if protected {
		err = verifyIngressBoundary(ctx, ingresses, rules, true)
	} else {
		observed := make([]domain.OPNsenseRuleEvidence, len(rules))
		for i, rule := range rules {
			position, digest := selectActiveRule(active.root, models[i])
			rule.Rule = models[i]
			rule.PFRulePosition, rule.PFRuleDigest, rule.PFRulesDigest = position, digest, hashObservation(active.expanded)
			observed[i] = rule
		}
		err = VerifyIngressBoundary(ctx, ingresses, observed)
	}
	if err != nil {
		return empty, err
	}
	again, err := observeRouteGuardModels(ctx, rules, modelProtected)
	if err != nil || !reflect.DeepEqual(models, again) {
		return empty, ErrGatewayMutation
	}
	if current, err := observeActiveRuleSet(ctx); err != nil || !current.sameRules(active) {
		return empty, ErrGatewayMutation
	}
	raw, err := json.Marshal(models)
	if err != nil {
		return empty, err
	}
	return RouteGuardTransition{modelProtected, RouteGuardReadback{protected, hashObservation(string(raw)), hashObservation(active.expanded), unmanaged}}, nil
}

type routeGuardChange struct {
	UUID      string `json:"uuid"`
	Lease     string `json:"lease"`
	Digest    string `json:"digest"`
	Gateway   string `json:"gateway"`
	Interface string `json:"interfaceKey"`
	Device    string `json:"device"`
	NextHop   string `json:"nextHop"`
	Previous  string `json:"previousEnabled"`
	Enabled   string `json:"enabled"`
}

// SetRouteGuard uses the registered configd action and changes only the
// enabled leaf. It accepts an exact already-current model after a crash.
// PF activation, scoped state removal and signing remain separate steps.
func SetRouteGuard(ctx context.Context, lock *os.File, rules []domain.OPNsenseRuleEvidence, protected bool) error {
	if ctx == nil || lock == nil || len(rules) == 0 || len(rules) > maxScopedGateways {
		return ErrGatewayMutation
	}
	changes := make([]routeGuardChange, 0, len(rules))
	for _, entry := range rules {
		if !entry.Valid() {
			return ErrGatewayMutation
		}
		r := entry.Rule
		g := r.TargetGateway
		changes = append(changes, routeGuardChange{r.UUID, r.Lease, r.ModelDigest, g.Name, g.InterfaceKey, g.Device, g.NextHop.String(), guardEnabled(!protected), guardEnabled(protected)})
	}
	raw, err := json.Marshal(changes)
	if err != nil || len(raw) > 64<<10 {
		return ErrGatewayMutation
	}
	nonce, discard, err := writeGatewayRequest(raw)
	if err != nil {
		return err
	}
	defer discard()
	result, err := runManagedConfigd(ctx, 8*time.Second, lock, "switchyard", "guard-write", nonce)
	var reply struct {
		Status string `json:"status"`
		Rules  []struct {
			UUID    string `json:"uuid"`
			Enabled string `json:"enabled"`
		} `json:"rules"`
	}
	decoder := json.NewDecoder(strings.NewReader(result))
	decoder.DisallowUnknownFields()
	if err != nil || decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF ||
		(reply.Status != "saved" && reply.Status != "already-current") || len(reply.Rules) != len(changes) {
		return errors.Join(ErrGatewayMutation, err)
	}
	for i, row := range reply.Rules {
		if row.UUID != changes[i].UUID || row.Enabled != changes[i].Enabled {
			return ErrGatewayMutation
		}
	}
	return syncNativeConfig()
}
