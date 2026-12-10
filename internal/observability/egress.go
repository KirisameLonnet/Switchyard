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
	// egressPhaseSince is when the current phase began. The node alerts on a
	// candidate that stays suspect past its stall threshold, which needs the
	// phase's age rather than only which phase it is.
	egressPhaseSince = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "switchyard_egress_phase_since_timestamp_seconds",
		Help: "Unix timestamp at which one egress entered its current phase.",
	}, []string{"tenant", "egress_id", "phase"})
)

func init() {
	registry.MustRegister(egressHealth, egressSwitch, egressProbeSuccess, egressPhaseSince)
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
			egressPhaseSince.DeleteLabelValues(tenant, state.EgressID, string(phase))
		}
	}
	egressHealth.WithLabelValues(tenant, state.EgressID, string(state.Phase)).Set(1)
	if !state.ChangedAt.IsZero() {
		egressPhaseSince.WithLabelValues(tenant, state.EgressID, string(state.Phase)).Set(float64(state.ChangedAt.Unix()))
	}
}

// ObserveEgressSwitch counts one local switch from one egress to another. Both
// labels are egress IDs, which is what the alert rule reports; a managed block
// has no target egress, so it is not a candidate switch.
func ObserveEgressSwitch(tenant, egressID, from, to string) {
	if tenant == "" || egressID == "" || from == "" || to == "" || from == to {
		return
	}
	egressSwitch.WithLabelValues(tenant, egressID, from, to).Inc()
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
