//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/egresshealth"
	"switchyard/internal/observability"
	"switchyard/internal/platform/egressprobe"
	"switchyard/internal/platform/linuxnft"
)

// nodeEgressSwitchConfig is one node's local egress switching setup. Probe
// targets are registered per egress and are literal addresses, never names.
type nodeEgressSwitchConfig struct {
	Scope       domain.NodeRecoveryScope     `json:"scope"`
	PlanHash    string                       `json:"planHash"`
	Interval    time.Duration                `json:"interval"`
	ProbeMark   uint32                       `json:"probeMark"`
	EgressMark  uint32                       `json:"egressMark"`
	Directive   domain.EgressSwitchDirective `json:"directive,omitempty"`
	Pins        []domain.EgressSwitchPin     `json:"pins,omitempty"`
	Probes      []nodeEgressProbeConfig      `json:"probes"`
	Journal     string                       `json:"journalDirectory"`
	ProbeListen string                       `json:"probeListen,omitempty"`
	SigningKey  string                       `json:"signingKey"`
	Executors   agent.RoutedExecutor         `json:"routedExecutor"`
	Receipt     nodeReceiptEndpoint          `json:"receipt"`
}

type nodeEgressProbeConfig struct {
	EgressID string                   `json:"egressId"`
	Device   string                   `json:"device"`
	Config   domain.EgressProbeConfig `json:"config"`
}

func runNodeEgressSwitchWatch(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-egress-switch-watch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile singleArgument
	flags.Var(&configFile, "config", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set {
		return errors.New("usage: switchyard node-egress-switch-watch --config FILE")
	}
	var config nodeEgressSwitchConfig
	if !readNodeEgressSwitchConfig(configFile.value, &config) {
		return errors.New("invalid private egress switch configuration")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The egress metrics are scraped from this process: probes, health and
	// switches have no other exporter on a node.
	probe, err := startRuntimeProbe(ctx, config.ProbeListen, func(context.Context) error { return nil })
	if err != nil {
		return err
	}
	defer probe.close()
	watch, err := newNodeEgressSwitchWatch(config, out)
	if err != nil {
		return err
	}
	return watch.run(ctx)
}

// readNodeEgressSwitchConfig reads a private (group/world-inaccessible) JSON
// file and refuses unknown fields, so a typo cannot silently disable a probe.
func readNodeEgressSwitchConfig(path string, config *nodeEgressSwitchConfig) bool {
	var info unix.Stat_t
	file, err := openIntentFile(path)
	if err != nil {
		return false
	}
	defer file.Close()
	if unix.Fstat(int(file.Fd()), &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0077 != 0 {
		return false
	}
	decoder := json.NewDecoder(io.LimitReader(file, 256<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(config) != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	// The directive is the site policy (company fixed, dorm auto), so an
	// unusable one is refused at startup instead of failing every round. An
	// omitted directive keeps the shipped automatic default.
	if config.Scope.TenantID == "" || config.Scope.NodeID == "" || config.Scope.NamespaceID == "" ||
		len(config.PlanHash) != 64 || config.Interval < 100*time.Millisecond ||
		config.ProbeMark == 0 || config.ProbeMark == config.EgressMark || len(config.Probes) == 0 ||
		config.Journal == "" || config.SigningKey == "" {
		return false
	}
	if config.Directive != (domain.EgressSwitchDirective{}) && !config.Directive.Valid() {
		return false
	}
	for _, pin := range config.Pins {
		if pin.GroupID == "" || pin.PlanHash != config.PlanHash || pin.IssuedAt.IsZero() {
			return false
		}
	}
	return true
}

// egressProbeSet owns one bound probe per registered egress. Probing never
// changes routing or firewall state; it only produces health evidence.
// egressRunner is one bound probe. It is an interface so a test can supply
// evidence without opening a socket; the platform probe is the only production
// implementation.
type egressRunner interface {
	Run(context.Context, time.Time) (domain.EgressProbeResult, error)
}

type egressProbeSet struct {
	probes map[string]egressRunner
}

func newEgressProbeSet(config nodeEgressSwitchConfig) (egressProbeSet, error) {
	set := egressProbeSet{probes: make(map[string]egressRunner, len(config.Probes))}
	for _, probe := range config.Probes {
		if _, duplicate := set.probes[probe.EgressID]; duplicate {
			return egressProbeSet{}, errors.New("duplicate egress probe")
		}
		built, err := egressprobe.New(probe.Device, config.ProbeMark, probe.Config)
		if err != nil {
			return egressProbeSet{}, errors.New("invalid egress probe")
		}
		set.probes[probe.EgressID] = built
	}
	return set, nil
}

// probe runs every registered probe once at the same instant and feeds the
// health machine. A probe that cannot report evidence leaves its last state
// untouched, which never proves a candidate usable. Every accepted result is
// published as metrics before the decision round, so a stalled probe stays
// visible instead of looking healthy by omission.
func (s egressProbeSet) probe(ctx context.Context, tenant string, machine *egresshealth.Machine, now time.Time) {
	for id, probe := range s.probes {
		result, err := probe.Run(ctx, now)
		if err != nil {
			continue
		}
		state, _, err := machine.Feed(id, result)
		if err != nil {
			continue
		}
		observability.ObserveEgressProbe(tenant, id, result)
		observability.ObserveEgressHealth(tenant, state)
	}
}

type nodeEgressSwitchWatch struct {
	config   nodeEgressSwitchConfig
	probes   egressProbeSet
	engine   agent.EgressSwitchEngine
	program  domain.LinuxRoutedProgram
	key      ed25519.PrivateKey
	receiver *grpc.ClientConn
	client   v1.RoutedReceiptServiceClient
	send     func(context.Context, agent.EgressSwitchQueued) error
	out      *json.Encoder
}

func newNodeEgressSwitchWatch(config nodeEgressSwitchConfig, out io.Writer) (*nodeEgressSwitchWatch, error) {
	probes, err := newEgressProbeSet(config)
	if err != nil {
		return nil, err
	}
	key, err := readLocalRoutedSigningKey(config.SigningKey)
	if err != nil {
		return nil, err
	}
	if config.Journal != config.Executors.JournalDirectory {
		return nil, errors.New("egress switch journal must be the routed executor journal")
	}
	// The confirmed program is read from the routed journal, so the switch
	// never invents a candidate list the node did not install.
	confirmedHash, err := config.Executors.SignedRoutedPlanHash()
	if err != nil || confirmedHash != config.PlanHash {
		return nil, errors.New("no confirmed routed program for this plan")
	}
	program, err := config.Executors.ConfirmedRoutedProgram(config.PlanHash)
	if err != nil || len(program.Selectors) == 0 {
		return nil, errors.New("the confirmed program has no local selector")
	}
	receiver, err := openNodeReceiptConnection(config.Receipt)
	if err != nil {
		return nil, err
	}
	client := v1.NewRoutedReceiptServiceClient(receiver)
	engine := agent.EgressSwitchEngine{JournalDirectory: config.Journal, TenantID: config.Scope.TenantID,
		NodeID: config.Scope.NodeID, NamespaceID: config.Scope.NamespaceID, Key: key,
		Dataplane: agent.NFTSwitchDataplane{NFTPath: config.Executors.NFTPath, Tenant: config.Scope.TenantID,
			Leases: config.Executors.Leases, Program: program}}
	engine.Observe = func(o domain.EgressSwitchObservation) {
		if o.Blocked {
			return
		}
		observability.ObserveEgressSwitch(config.Scope.TenantID, o.ToEgressID, o.FromEgressID, o.ToEgressID)
	}
	watch := &nodeEgressSwitchWatch{config: config, probes: probes, engine: engine, program: program, key: key,
		receiver: receiver, client: client, out: json.NewEncoder(out)}
	watch.send = watch.record
	return watch, nil
}

func (w *nodeEgressSwitchWatch) run(ctx context.Context) error {
	defer w.receiver.Close()
	// Restore the persisted health and switch state first, so a restart
	// resumes the saved positions and probe history instead of starting the
	// published initial position again (icsm-1411 relies on this).
	machine := egresshealth.New()
	for _, probe := range w.config.Probes {
		if err := machine.Register(probe.EgressID, probe.Config, time.Now()); err != nil {
			return err
		}
	}
	for ctx.Err() == nil {
		now := time.Now()
		w.probes.probe(ctx, w.config.Scope.TenantID, machine, now)
		health := make(map[string]domain.EgressHealthState)
		for _, state := range machine.States() {
			health[state.EgressID] = state
		}
		states, count, err := w.engine.Reconcile(ctx, w.config.PlanHash, w.program, w.directives(), w.pins(), health, now)
		if err != nil {
			return err
		}
		if err := w.emit(states, count); err != nil {
			return err
		}
		if err := w.reportDrift(ctx); err != nil {
			return err
		}
		// Delivery is best effort: the queue is durable, so an offline control
		// plane only delays evidence and the next round replays it.
		if _, err := w.engine.Deliver(ctx, w.config.PlanHash, w.send); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// A rejected record is reported, not retried forever: the durable
			// copy stays queued for the next successful round.
			w.out.Encode(map[string]string{"state": "report-deferred"})
		}
		timer := time.NewTimer(w.config.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil
}

// pins returns the operator's manual choices keyed by group. Each pin names its
// own group and plan; the engine refuses a pin for another version, so a stale
// controller instruction can never move a selector.
func (w *nodeEgressSwitchWatch) pins() map[string]domain.EgressSwitchPin {
	if len(w.config.Pins) == 0 {
		return nil
	}
	pins := make(map[string]domain.EgressSwitchPin, len(w.config.Pins))
	for _, pin := range w.config.Pins {
		pins[pin.GroupID] = pin
	}
	return pins
}

func (w *nodeEgressSwitchWatch) directives() map[string]domain.EgressSwitchDirective {
	directives := make(map[string]domain.EgressSwitchDirective, len(w.program.Selectors))
	for _, group := range w.program.Selectors {
		directives[group.ID] = w.config.Directive
	}
	return directives
}

// reportDrift reads each published selector and reports any element the node
// did not authorize. It never adopts the foreign value: the watch keeps its own
// position and the control plane records the conflict as external drift.
func (w *nodeEgressSwitchWatch) reportDrift(ctx context.Context) error {
	conflicts, err := w.engine.EgressSwitchDrift(ctx, w.config.PlanHash, w.program, func(ctx context.Context, group string) (domain.SelectorPosition, bool, error) {
		return linuxnft.ReadSelector(ctx, w.config.Executors.NFTPath, w.program, group)
	})
	if err != nil {
		return nil
	}
	for _, conflict := range conflicts {
		raw, err := json.Marshal(conflict)
		if err != nil {
			return err
		}
		report, cancel := context.WithTimeout(ctx, 4*time.Second)
		_, sendErr := w.client.RecordEgressSwitchConflict(report, &v1.RecordEgressSwitchConflictRequest{SignedConflict: raw})
		cancel()
		if sendErr != nil {
			return nil
		}
	}
	return nil
}

// record delivers one queued signed record to the control plane. The RPC is
// chosen by the record kind, so the control plane can separate authorized
// switches from alerts.
func (w *nodeEgressSwitchWatch) record(ctx context.Context, item agent.EgressSwitchQueued) error {
	if item.Observation {
		_, err := w.client.RecordEgressSwitch(ctx, &v1.RecordEgressSwitchRequest{SignedObservation: item.Raw})
		return err
	}
	_, err := w.client.RecordEgressSwitchAlert(ctx, &v1.RecordEgressSwitchAlertRequest{SignedAlert: item.Raw})
	return err
}

func (w *nodeEgressSwitchWatch) emit(states map[string]domain.EgressSwitchState, queued int) error {
	if queued == 0 {
		return nil
	}
	for group, state := range states {
		if err := w.out.Encode(struct {
			Group    string `json:"group"`
			Position uint32 `json:"position"`
			Blocked  bool   `json:"blocked"`
		}{group, uint32(state.Position), state.Blocked}); err != nil {
			return err
		}
	}
	return nil
}
