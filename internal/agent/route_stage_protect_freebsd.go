//go:build freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

func ProtectOPNsenseRouteIngress(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformOPNsense) {
		return domain.SignedRouteStageReceipt{}, domain.ErrRouteStagePermit
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return domain.SignedRouteStageReceipt{}, err
	}
	return prepareReadOnlyRouteStage(ctx, opnsense.GatewayJournalDirectory, domain.ProtectIngress, permit, key,
		authorize, observeOPNsenseProtectedIngress)
}

func RefreshOPNsenseRouteIngress(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformOPNsense) {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return domain.SignedRouteStageObservation{}, err
	}
	return refreshReadOnlyRouteStage(ctx, opnsense.GatewayJournalDirectory, domain.ProtectIngress, permit, key,
		authorize, observeOPNsenseProtectedIngress)
}

func observeOPNsenseProtectedIngress(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, error) {
	if artifact.OPNsense == nil {
		return "", opnsense.ErrIngressBoundary
	}
	plan := artifact.OPNsense.Native
	ingresses := make([]opnsense.IngressIdentity, 0, len(plan.ManagedIngress))
	for _, ingress := range plan.ManagedIngress {
		ingresses = append(ingresses, opnsense.IngressIdentity{Device: ingress.Device, Source: ingress.Source})
	}
	evidence := make([]domain.OPNsenseRuleEvidence, 0, len(plan.Routes))
	models := make([]domain.OPNsenseFilterRule, 0, len(plan.Routes))
	for _, route := range plan.Routes {
		if len(route.Candidates) == 0 {
			return "", opnsense.ErrIngressBoundary
		}
		expected := route.Candidates[0].Evidence.Rule
		actual, err := opnsense.ObserveScopedRule(ctx, expected.UUID, expected.Lease, expected.TargetGateway.Name)
		if err != nil || !stagedOPNsenseRuleMatches(actual.Rule, expected, route) {
			return "", opnsense.ErrIngressBoundary
		}
		evidence = append(evidence, actual)
		// An authorized change of gateway preserves the protected predicate.
		model := actual.Rule
		model.CurrentGateway, model.TargetGateway = domain.OPNsenseGateway{}, domain.OPNsenseGateway{}
		models = append(models, model)
	}
	if err := opnsense.VerifyIngressBoundary(ctx, ingresses, evidence); err != nil {
		return "", err
	}
	raw, err := json.Marshal(struct {
		Ingresses []opnsense.IngressIdentity
		Rules     []domain.OPNsenseFilterRule
	}{ingresses, models})
	if err != nil {
		return "", opnsense.ErrIngressBoundary
	}
	sum := sha256.Sum256(append([]byte("switchyard.opnsense-route-ingress-observation.v2\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}
