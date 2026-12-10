package observability

import (
	"github.com/prometheus/client_golang/prometheus"

	"switchyard/internal/domain"
)

var egressPhases = []domain.EgressHealthPhase{
	domain.EgressHealthHealthy, domain.EgressHealthSuspect,
	domain.EgressHealthDown, domain.EgressHealthRecovering,
}

var (
	egressHealth = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "switchyard_egress_health_state",
		Help: "Current phase of one egress; only the current phase reports 1.",
	}, []string{"tenant", "egress_id", "phase"})
	egressSwitch = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "switchyard_egress_switch_total",
		Help: "Count of local selector switches from one egress to another.",
	}, []string{"tenant", "egress_id", "from", "to"})
	egressProbeSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "switchyard_egress_probe_last_success_timestamp_seconds",
		Help: "Unix timestamp of the last successful probe of one egress.",
	}, []string{"tenant", "egress_id"})
)

func init() {
	registry.MustRegister(egressHealth, egressSwitch, egressProbeSuccess)
}

func validEgressPhase(phase domain.EgressHealthPhase) bool {
	for _, known := range egressPhases {
		if phase == known {
			return true
		}
	}
	return false
}

// ObserveEgressHealth publishes one egress's current phase. Every other phase
// of the same egress is removed so the sum stays 1 and a stale phase cannot
// linger after a transition. The tenant comes from the node scope, never from a
// request field.
func ObserveEgressHealth(tenant string, state domain.EgressHealthState) {
	if tenant == "" || !state.Valid() {
		return
	}
	for _, phase := range egressPhases {
		if phase != state.Phase {
			egressHealth.DeleteLabelValues(tenant, state.EgressID, string(phase))
		}
	}
	egressHealth.WithLabelValues(tenant, state.EgressID, string(state.Phase)).Set(1)
}

// ObserveEgressSwitch counts one local switch between two egresses. A blocked
// or pinned transition has no target egress, so it is not a candidate switch.
func ObserveEgressSwitch(tenant, egressID string, from, to domain.EgressHealthPhase) {
	if tenant == "" || egressID == "" || !validEgressPhase(from) || !validEgressPhase(to) || from == to {
		return
	}
	egressSwitch.WithLabelValues(tenant, egressID, string(from), string(to)).Inc()
}

// ObserveEgressProbe records the last successful probe. A failed probe leaves
// the timestamp alone, so a stalled probe keeps the previous success visible
// instead of looking healthy.
func ObserveEgressProbe(tenant, egressID string, result domain.EgressProbeResult) {
	if tenant == "" || egressID == "" || !result.Valid() || !result.Reachable || result.ObservedAt.IsZero() {
		return
	}
	egressProbeSuccess.WithLabelValues(tenant, egressID).Set(float64(result.ObservedAt.Unix()))
}
