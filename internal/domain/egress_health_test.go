package domain

import (
	"net/netip"
	"testing"
	"time"
)

func validEgressProbeConfig() EgressProbeConfig {
	config := DefaultEgressProbeConfig()
	config.Target = netip.MustParseAddr("203.0.113.7")
	config.Port = 443
	return config
}

func TestDefaultEgressProbeConfigMatchesTunController(t *testing.T) {
	config := DefaultEgressProbeConfig()
	if config.Interval != 10*time.Second || config.FailureThreshold != 3 || config.RecoverySuccesses != 6 ||
		config.RecoveryWindow != 120*time.Second || config.MinDwell != 120*time.Second {
		t.Fatalf("defaults differ from tun_controller: %+v", config)
	}
	// The target still has to be registered, but does not change the defaults.
	config.Target = netip.MustParseAddr("203.0.113.7")
	config.Port = 443
	if !config.Valid() {
		t.Fatal("registered defaults were refused")
	}
}

func TestEgressProbeConfigRejectsUnsafeOrImpossibleSchedules(t *testing.T) {
	edit := func(change func(*EgressProbeConfig)) EgressProbeConfig {
		config := validEgressProbeConfig()
		change(&config)
		return config
	}
	for _, test := range []struct {
		name   string
		config EgressProbeConfig
	}{
		{"missing target", edit(func(c *EgressProbeConfig) { c.Target = netip.Addr{} })},
		{"dns name is not an address", edit(func(c *EgressProbeConfig) { c.Target = netip.Addr{} })},
		{"zoned target", edit(func(c *EgressProbeConfig) { c.Target = netip.MustParseAddr("fe80::1%eth0") })},
		{"4in6 target", edit(func(c *EgressProbeConfig) { c.Target = netip.MustParseAddr("::ffff:203.0.113.7") })},
		{"unspecified target", edit(func(c *EgressProbeConfig) { c.Target = netip.IPv4Unspecified() })},
		{"multicast target", edit(func(c *EgressProbeConfig) { c.Target = netip.MustParseAddr("239.1.1.1") })},
		{"missing port", edit(func(c *EgressProbeConfig) { c.Port = 0 })},
		{"unknown method", edit(func(c *EgressProbeConfig) { c.Method = "icmp" })},
		{"http path without slash", edit(func(c *EgressProbeConfig) { c.Path = "health" })},
		{"http path with space", edit(func(c *EgressProbeConfig) { c.Path = "/a b" })},
		{"tcp with path", edit(func(c *EgressProbeConfig) { c.Method = EgressProbeTCP })},
		{"timeout over interval", edit(func(c *EgressProbeConfig) { c.Timeout = c.Interval + time.Second })},
		{"zero failures", edit(func(c *EgressProbeConfig) { c.FailureThreshold = 0 })},
		{"zero successes", edit(func(c *EgressProbeConfig) { c.RecoverySuccesses = 0 })},
		// Six successes one interval apart need a window of at least five
		// intervals; the window is inclusive, so 40s cannot hold them.
		{"window shorter than the successes", edit(func(c *EgressProbeConfig) {
			c.RecoverySuccesses, c.RecoveryWindow = 6, 40*time.Second
		})},
		{"window shorter than one interval", edit(func(c *EgressProbeConfig) { c.RecoveryWindow = time.Second })},
		{"negative dwell", edit(func(c *EgressProbeConfig) { c.MinDwell = -time.Second })},
		{"interval below the bound", edit(func(c *EgressProbeConfig) {
			c.Interval, c.Timeout = 10*time.Millisecond, 5*time.Millisecond
		})},
		{"timeout above the bound", edit(func(c *EgressProbeConfig) { c.Timeout = 2 * time.Minute })},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.config.Valid() {
				t.Fatalf("unsafe schedule accepted: %+v", test.config)
			}
		})
	}
	if !validEgressProbeConfig().Valid() {
		t.Fatal("valid config refused")
	}
}

func TestEgressProbeResultRequiresConsistentCarrierAndFailure(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	valid := EgressProbeResult{ObservedAt: at, CarrierUp: true, Reachable: true, Latency: 3 * time.Millisecond}
	if !valid.Valid() {
		t.Fatal("successful probe refused")
	}
	for _, test := range []struct {
		name   string
		result EgressProbeResult
	}{
		{"zero time", EgressProbeResult{CarrierUp: true, Reachable: true}},
		{"negative latency", EgressProbeResult{ObservedAt: at, CarrierUp: true, Reachable: true, Latency: -1}},
		{"reachable without carrier", EgressProbeResult{ObservedAt: at, Reachable: true}},
		{"reachable with a failure", EgressProbeResult{ObservedAt: at, CarrierUp: true, Reachable: true, Failure: EgressProbeTimedOut}},
		{"timeout without carrier", EgressProbeResult{ObservedAt: at, Failure: EgressProbeTimedOut}},
		{"timeout without a failure", EgressProbeResult{ObservedAt: at, CarrierUp: true}},
		{"carrier down while carrier is up", EgressProbeResult{ObservedAt: at, CarrierUp: true, Failure: EgressProbeCarrierDown}},
		{"failures without an observation", EgressProbeResult{ObservedAt: at, CarrierUp: true, Failure: "bogus"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.result.Valid() {
				t.Fatalf("inconsistent result accepted: %+v", test.result)
			}
		})
	}
	// Carrier unreadable is an explicit no-attempt outcome.
	if !(EgressProbeResult{ObservedAt: at, Failure: EgressProbeCarrierUnknown}).Valid() {
		t.Fatal("carrier unknown refused")
	}
	if !(EgressProbeResult{ObservedAt: at, Failure: EgressProbeCarrierDown}).Valid() {
		t.Fatal("carrier down refused")
	}
}

func TestEgressHealthStateRequiresAKnownPhase(t *testing.T) {
	state := EgressHealthState{EgressID: "egress", Phase: EgressHealthHealthy}
	if !state.Valid() {
		t.Fatal("valid state refused")
	}
	for _, phase := range []EgressHealthPhase{EgressHealthSuspect, EgressHealthDown, EgressHealthRecovering} {
		state.Phase = phase
		if !state.Valid() || !phase.Valid() {
			t.Fatalf("phase %s refused", phase)
		}
	}
	state.Phase = "unknown"
	if state.Valid() || state.Phase.Valid() {
		t.Fatal("unknown phase accepted")
	}
	state.Phase, state.EgressID = EgressHealthHealthy, ""
	if state.Valid() {
		t.Fatal("state without an egress id accepted")
	}
	state.EgressID = "egress\n"
	if state.Valid() {
		t.Fatal("state with a control character accepted")
	}
}
