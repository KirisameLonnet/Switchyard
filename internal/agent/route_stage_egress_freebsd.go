//go:build freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

var errOPNsenseStageEgress = errors.New("OPNsense native stage egress could not be verified")

func PrepareOPNsenseRouteEgress(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
) (domain.SignedRouteStageReceipt, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformOPNsense) {
		return domain.SignedRouteStageReceipt{}, domain.ErrRouteStagePermit
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return domain.SignedRouteStageReceipt{}, err
	}
	return prepareReadOnlyRouteStage(ctx, opnsense.GatewayJournalDirectory, domain.PrepareEgress, permit, key, authorize, observeOPNsenseRouteEgress)
}

func RefreshOPNsenseRouteEgress(ctx context.Context, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
) (domain.SignedRouteStageObservation, error) {
	if permit.Target.Platform != string(compiler.RoutePlatformOPNsense) {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	if err := ensureOPNsenseJournalDirectory(); err != nil {
		return domain.SignedRouteStageObservation{}, err
	}
	return refreshReadOnlyRouteStage(ctx, opnsense.GatewayJournalDirectory, domain.PrepareEgress, permit, key, authorize, observeOPNsenseRouteEgress)
}

type opnsenseStageEgress struct {
	RuleUUID     string
	EgressID     string
	Gateway      domain.OPNsenseGateway
	DeviceIndex  int
	DeviceMTU    int
	NextHopRoute domain.OPNsenseReturnRoute
}

func observeOPNsenseRouteEgress(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, error) {
	if artifact.OPNsense == nil {
		return "", errOPNsenseStageEgress
	}
	if p := artifact.OPNsense.Native.Policy; p != nil {
		if err := verifyPreparedPFPaths(ctx, artifact.OPNsense); err != nil {
			return "", err
		}
		return p.PathDigest, nil
	}
	if len(artifact.OPNsense.Native.Routes) == 0 {
		return "", errOPNsenseStageEgress
	}
	held := false
	first, firstRules, err := snapshotOPNsenseEgress(ctx, artifact.OPNsense, held)
	if err != nil {
		held = true
		first, firstRules, err = snapshotOPNsenseEgress(ctx, artifact.OPNsense, held)
		if err != nil {
			return "", err
		}
	}
	second, secondRules, err := snapshotOPNsenseEgress(ctx, artifact.OPNsense, held)
	if err != nil || firstRules != secondRules || !slices.Equal(first, second) {
		return "", errOPNsenseStageEgress
	}
	raw, err := json.Marshal(second)
	if err != nil {
		return "", errOPNsenseStageEgress
	}
	sum := sha256.Sum256(append([]byte("switchyard.opnsense-route-egress-observation.v2\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}

func snapshotOPNsenseEgress(ctx context.Context, plan *compiler.OPNsenseStagedPlan, held bool) ([]opnsenseStageEgress, string, error) {
	var rows []opnsenseStageEgress
	var rulesDigest string
	if held {
		var rules []domain.OPNsenseRuleEvidence
		var ingresses []opnsense.IngressIdentity
		for _, route := range plan.Native.Routes {
			if len(route.Candidates) != 1 {
				return nil, "", errOPNsenseStageEgress
			}
			rules = append(rules, route.Candidates[0].Evidence)
		}
		for _, ingress := range plan.Native.ManagedIngress {
			ingresses = append(ingresses, opnsense.IngressIdentity{Device: ingress.Device, Source: ingress.Source})
		}
		guard, err := opnsense.ObserveRouteGuardTransition(ctx, rules, ingresses)
		if err != nil {
			return nil, "", errOPNsenseStageEgress
		}
		rulesDigest = guard.Native.PFDigest
	}
	for i, route := range plan.Native.Routes {
		for _, candidate := range route.Candidates {
			expected := candidate.Evidence.Rule
			gateway := expected.TargetGateway
			if !held {
				current, err := opnsense.ObserveScopedRule(ctx, expected.UUID, expected.Lease, gateway.Name)
				if err != nil || rulesDigest != "" && rulesDigest != current.PFRulesDigest || !stagedOPNsenseRuleMatches(current.Rule, expected, route) {
					return nil, "", errOPNsenseStageEgress
				}
				rulesDigest = current.PFRulesDigest
			}
			device, err := net.InterfaceByName(gateway.Device)
			if err != nil || device.Index <= 0 || device.MTU < int(candidate.MaxPacketBytes) ||
				device.Flags&(net.FlagUp|net.FlagRunning) != net.FlagUp|net.FlagRunning {
				return nil, "", errOPNsenseStageEgress
			}
			nextHop := gateway.NextHop
			if nextHop.Is6() && nextHop.IsLinkLocalUnicast() {
				nextHop = nextHop.WithZone(gateway.Device)
			}
			native, err := opnsense.ObserveReturnRoute(ctx, nextHop)
			if err != nil || native.Gateway.IsValid() || native.Device != gateway.Device {
				return nil, "", errOPNsenseStageEgress
			}
			if origin := plan.ReturnPaths[i].MeshOrigin; origin != nil {
				if native != origin.NextHop || opnsense.VerifyMeshInterfaceUntranslated(ctx, gateway.Device, expected.Source) != nil {
					return nil, "", errOPNsenseStageEgress
				}
			}
			rows = append(rows, opnsenseStageEgress{RuleUUID: expected.UUID, EgressID: candidate.EgressID,
				Gateway: gateway, DeviceIndex: device.Index, DeviceMTU: device.MTU, NextHopRoute: native})
		}
	}
	if len(rows) == 0 {
		return nil, "", errOPNsenseStageEgress
	}
	return rows, rulesDigest, nil
}

func stagedOPNsenseRuleMatches(current, expected domain.OPNsenseFilterRule, route compiler.OPNsensePlannedRoute) bool {
	if current.CurrentGateway != expected.CurrentGateway &&
		!slices.ContainsFunc(route.Candidates, func(candidate compiler.OPNsensePlannedGateway) bool {
			return candidate.Evidence.Rule.TargetGateway == current.CurrentGateway
		}) {
		return false
	}
	current.CurrentGateway = expected.CurrentGateway
	return current == expected
}
