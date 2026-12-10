//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/egresshealth"
	"switchyard/internal/egressswitch"
	"switchyard/internal/observability"
	"switchyard/internal/platform/egressprobe"
	"switchyard/internal/platform/linuxnft"
)

// nodeEgressSwitchConfig is one node's local egress switching setup. Probe
// targets are registered per egress and are literal addresses, never names.
type nodeEgressSwitchConfig struct {
	Scope      domain.NodeRecoveryScope `json:"scope"`
	PlanHash   string                   `json:"planHash"`
	Interval   time.Duration            `json:"interval"`
	ProbeMark  uint32                   `json:"probeMark"`
	EgressMark uint32                   `json:"egressMark"`
	// Directives are the offline fallback per-group policies. The control
	// plane's signed directives override them; a group with no entry at all
	// uses the site default.
	Directives  map[string]domain.EgressSwitchDirective `json:"directives,omitempty"`
	DefaultMode domain.EgressSwitchMode                 `json:"defaultMode,omitempty"`
	// Pins are the offline fallback manual choices, used only when the control
	// plane has never issued a directive for the group.
	Pins   []domain.EgressSwitchPin `json:"pins,omitempty"`
	Probes []nodeEgressProbeConfig  `json:"probes"`
	// AuthorityPublicKey is the control plane's directive-signing key, in
	// raw URL-safe base64. It is the node's enrolled trust root, never the
	// node's own key: a directive signed by this node must be refused.
	AuthorityPublicKey string               `json:"authorityPublicKey"`
	Journal            string               `json:"journalDirectory"`
	ProbeListen        string               `json:"probeListen,omitempty"`
	SigningKey         string               `json:"signingKey"`
	Executors          agent.RoutedExecutor `json:"routedExecutor"`
	Receipt            nodeReceiptEndpoint  `json:"receipt"`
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
	// The switching policy is per group, with a site default for the rest. A
	// group configured with an unusable directive is refused at startup rather
	// than failing every round; a group with no entry is not an error.
	if config.Scope.TenantID == "" || config.Scope.NodeID == "" || config.Scope.NamespaceID == "" ||
		len(config.PlanHash) != 64 || config.Interval < 100*time.Millisecond ||
		config.ProbeMark == 0 || config.ProbeMark == config.EgressMark || len(config.Probes) == 0 ||
		config.Journal == "" || config.SigningKey == "" {
		return false
	}
	if _, _, err := domain.NodeRecoveryPublicKey(config.AuthorityPublicKey); err != nil {
		return false
	}
	if config.DefaultMode != "" && !config.DefaultMode.Valid() {
		return false
	}
	for group, directive := range config.Directives {
		if group == "" || !directive.Valid() {
			return false
		}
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
	// issued holds the signed operator directives in force, loaded from the
	// journal at startup and refreshed from the control plane. It is replaced
	// wholesale under its mutex, so the decision loop never reads a torn map.
	issuedMu sync.RWMutex
	issued   map[string]domain.EgressSwitchGroupDirective
	// deadLettered is the last reported dead-letter count, so the event is
	// emitted when it changes rather than every round.
	deadLettered int
	// unknownGroupPins tracks the offline pins already reported as unknown.
	unknownGroupPins map[string]bool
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
	issued, err := engine.LoadEgressSwitchDirectives(config.PlanHash)
	if err != nil {
		return nil, err
	}
	watch := &nodeEgressSwitchWatch{config: config, probes: probes, engine: engine, program: program, key: key,
		receiver: receiver, client: client, out: json.NewEncoder(out), issued: issued}
	watch.send = watch.record
	return watch, nil
}

func (w *nodeEgressSwitchWatch) run(ctx context.Context) error {
	defer w.receiver.Close()
	// Health starts fresh on every start: each candidate is suspect until a
	// probe proves it, and the first Reconcile adopts the persisted selector
	// position or the published initial. Probe failure history is not carried
	// across a restart, so recovery counts begin again.
	machine := egresshealth.New()
	for _, probe := range w.config.Probes {
		if err := machine.Register(probe.EgressID, probe.Config, time.Now()); err != nil {
			return err
		}
	}
	// Align the dataplane with the persisted group state. The state is
	// authoritative, so a restart resumes exactly the positions the node
	// recorded and a group from another plan restarts at its initial.
	if _, err := w.engine.Resume(ctx, w.config.PlanHash, w.program); err != nil {
		return err
	}
	wait := w.config.Interval
	// Operator directives are claimed in their own loop: a slow control plane
	// must never delay a local switch. The decision loop only reads what is
	// already persisted.
	go w.claimDirectives(ctx)
	for ctx.Err() == nil {
		now := time.Now()
		w.probes.probe(ctx, w.config.Scope.TenantID, machine, now)
		health := make(map[string]domain.EgressHealthState)
		for _, state := range machine.States() {
			health[state.EgressID] = state
		}
		// A transient failure (a busy journal, a fence, a dataplane hiccup)
		// must not stop the local switching: it is reported and retried with
		// backoff. Only an unusable configuration ends the watch.
		states, count, err := w.engine.Reconcile(ctx, w.config.PlanHash, w.program, w.directives(), w.pins(), health, now)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, egressswitch.ErrEgressSwitch) {
				return err
			}
			w.out.Encode(map[string]string{"state": "reconcile-deferred", "error": err.Error()})
			wait = nextEgressSwitchBackoff(wait, w.config.Interval)
			if !sleepOrDone(ctx, wait) {
				return nil
			}
			continue
		}
		wait = w.config.Interval
		if err := w.emit(states, count); err != nil {
			return err
		}
		if err := w.reportDrift(ctx); err != nil {
			w.out.Encode(map[string]string{"state": "drift-deferred", "error": err.Error()})
		}
		// Delivery is best effort: the queue is durable, so an offline control
		// plane only delays evidence; a retryable failure keeps the record and
		// the next round replays it. A record the control plane proved
		// unacceptable is retired by Deliver and reported here.
		if _, err := w.engine.Deliver(ctx, w.config.PlanHash, w.send); err != nil && ctx.Err() != nil {
			return nil
		} else if err != nil {
			w.out.Encode(map[string]string{"state": "report-deferred"})
		}
		// Retired records are visible, so refused evidence is never silent.
		if dead, err := w.engine.DeadLetter(w.config.PlanHash); err == nil {
			if len(dead) != w.deadLettered {
				w.deadLettered = len(dead)
				w.out.Encode(struct {
					State string `json:"state"`
					Count int    `json:"count"`
				}{"report-dead-lettered", len(dead)})
			}
		}
		if !sleepOrDone(ctx, wait) {
			return nil
		}
	}
	return nil
}

// nextEgressSwitchBackoff doubles the retry delay up to one minute, so a
// persistent transient failure does not spin.
func nextEgressSwitchBackoff(current, interval time.Duration) time.Duration {
	if current < interval {
		current = interval
	}
	if current < time.Minute {
		current *= 2
	}
	if current > time.Minute {
		current = time.Minute
	}
	return current
}

func sleepOrDone(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// pins returns the manual choices in force keyed by group. A signed control
// plane directive wins; the configuration pin is only the offline fallback, and
// a directive that revoked its pin clears it. Each pin names its own group and
// plan, so a stale one is refused rather than applied.
func (w *nodeEgressSwitchWatch) pins() map[string]domain.EgressSwitchPin {
	w.issuedMu.RLock()
	issued := w.issued
	w.issuedMu.RUnlock()
	if len(w.config.Pins) == 0 && len(issued) == 0 {
		return nil
	}
	known := make(map[string]bool, len(w.program.Selectors))
	for _, group := range w.program.Selectors {
		known[group.ID] = true
	}
	pins := make(map[string]domain.EgressSwitchPin, len(w.config.Pins))
	for _, pin := range w.config.Pins {
		// An offline pin for a group this version does not publish is
		// refused and reported once, rather than silently doing nothing.
		if !known[pin.GroupID] {
			w.reportUnknownGroupPin(pin.GroupID)
			continue
		}
		pins[pin.GroupID] = pin
	}
	for group, directive := range issued {
		if directive.Pin != nil {
			pins[group] = *directive.Pin
		} else {
			delete(pins, group)
		}
	}
	return pins
}

// reportUnknownGroupPin records an offline pin that names no published group.
// It is emitted once per group so a persistent typo does not flood.
func (w *nodeEgressSwitchWatch) reportUnknownGroupPin(group string) {
	if w.unknownGroupPins == nil {
		w.unknownGroupPins = map[string]bool{}
	}
	if w.unknownGroupPins[group] {
		return
	}
	w.unknownGroupPins[group] = true
	w.out.Encode(struct {
		State string `json:"state"`
		Group string `json:"group"`
	}{"pin-unknown-group", group})
}

// directives resolves every published group to one valid policy. A signed
// control plane directive wins; otherwise the offline fallback applies, and a
// group with neither uses the site default. A zero entry is not a policy, so an
// omitted group can never make the engine refuse the round.
func (w *nodeEgressSwitchWatch) directives() map[string]domain.EgressSwitchDirective {
	w.issuedMu.RLock()
	issuedDirectives := w.issued
	w.issuedMu.RUnlock()
	directives := make(map[string]domain.EgressSwitchDirective, len(w.program.Selectors))
	for _, group := range w.program.Selectors {
		issued, ok := issuedDirectives[group.ID]
		if ok {
			directives[group.ID] = issued.Directive
			continue
		}
		directive, ok := w.config.Directives[group.ID]
		if !ok || directive == (domain.EgressSwitchDirective{}) {
			directive = domain.DefaultEgressSwitchDirective()
			if w.config.DefaultMode != "" {
				directive.Mode = w.config.DefaultMode
			}
		}
		directives[group.ID] = directive
	}
	return directives
}

// claimDirectives polls signed operator directives in the background. The
// decision loop never waits for this: a slow or offline control plane must not
// delay a local switch, and the loop reads only the persisted directives.
func (w *nodeEgressSwitchWatch) claimDirectives(ctx context.Context) {
	for ctx.Err() == nil {
		if err := w.claimDirective(ctx); err != nil && ctx.Err() != nil {
			return
		}
		if !sleepOrDone(ctx, w.config.Interval) {
			return
		}
	}
}

// claimDirective polls one signed operator directive for this plan and applies
// it. A refused directive is reported and left for the next round; a directive
// for another plan is never returned by the control plane.
func (w *nodeEgressSwitchWatch) claimDirective(ctx context.Context) error {
	claim, cancel := context.WithTimeout(ctx, 6*time.Second)
	response, err := w.client.ClaimEgressSwitchDirective(claim, &v1.ClaimEgressSwitchDirectiveRequest{PlanHash: w.config.PlanHash})
	cancel()
	if err != nil || len(response.GetDirective()) == 0 {
		return err
	}
	var signed domain.SignedEgressSwitchGroupDirective
	if json.Unmarshal(response.GetDirective(), &signed) != nil {
		return errors.New("invalid operator egress switch directive")
	}
	signer := domain.NodeRecoverySigner{Scope: w.config.Scope, PublicKey: w.config.AuthorityPublicKey}
	groups := make(map[string]bool, len(w.program.Selectors))
	for _, group := range w.program.Selectors {
		groups[group.ID] = true
	}
	directives, err := w.engine.ApplyEgressSwitchDirective(ctx, w.config.PlanHash, signed, signer, time.Now(), groups)
	if err != nil {
		w.out.Encode(map[string]string{"state": "directive-rejected", "error": err.Error()})
		return nil
	}
	w.issuedMu.Lock()
	w.issued = directives
	w.issuedMu.Unlock()
	// Confirm the applied directive so the control plane knows it reached the
	// node. A failed confirmation is retried next round because the control
	// plane reissues until it is acknowledged.
	receipt := sha256.Sum256([]byte(signed.Signature + w.config.PlanHash))
	report, cancel := context.WithTimeout(ctx, 6*time.Second)
	_, _ = w.client.ReportEgressSwitchDirective(report, &v1.ReportEgressSwitchDirectiveRequest{
		Directive: response.GetDirective(), Receipt: receipt[:]})
	cancel()
	return nil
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
	report, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if item.Observation {
		_, err := w.client.RecordEgressSwitch(report, &v1.RecordEgressSwitchRequest{SignedObservation: item.Raw})
		return egressSwitchDeliveryError(err)
	}
	_, err := w.client.RecordEgressSwitchAlert(report, &v1.RecordEgressSwitchAlertRequest{SignedAlert: item.Raw})
	return egressSwitchDeliveryError(err)
}

// egressSwitchDeliveryError separates "the control plane proved this record
// unacceptable" from "try again later". Only the first is retired, because
// retrying a refused record would stop every later observation forever.
func egressSwitchDeliveryError(err error) error {
	if err == nil {
		return nil
	}
	if status.Code(err) == codes.FailedPrecondition || status.Code(err) == codes.InvalidArgument {
		return errors.Join(agent.ErrEgressSwitchRejected, err)
	}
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
