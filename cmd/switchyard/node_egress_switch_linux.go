//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"maps"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/egresshealth"
	"switchyard/internal/observability"
	"switchyard/internal/platform/egressprobe"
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
	AuthorityPublicKey string `json:"authorityPublicKey,omitempty"`
	// AuthorityPublicKeys is the trust set for two-site control planes: one
	// directive-signing key per site. A directive signed by any one of them is
	// accepted and any other key is refused. It is merged with
	// AuthorityPublicKey, which stays valid for single-site configurations.
	AuthorityPublicKeys []string             `json:"authorityPublicKeys,omitempty"`
	Journal             string               `json:"journalDirectory"`
	ProbeListen         string               `json:"probeListen,omitempty"`
	SigningKey          string               `json:"signingKey"`
	OpenWrtPolicy       bool                 `json:"openWrtPolicy,omitempty"`
	NFTPath             string               `json:"nftPath,omitempty"`
	Executors           agent.RoutedExecutor `json:"routedExecutor,omitempty"`
	Receipt             nodeReceiptEndpoint  `json:"receipt"`
}

// authoritySigners is the node's control-plane trust set, deduplicated and in
// configuration order.
func (c nodeEgressSwitchConfig) authoritySigners() []domain.NodeRecoverySigner {
	var signers []domain.NodeRecoverySigner
	seen := map[string]bool{}
	for _, key := range append([]string{c.AuthorityPublicKey}, c.AuthorityPublicKeys...) {
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		signers = append(signers, domain.NodeRecoverySigner{Scope: c.Scope, PublicKey: key})
	}
	return signers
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
	validPlanHash := len(config.PlanHash) == 64 || (config.OpenWrtPolicy && config.PlanHash == "" && len(config.Pins) == 0)
	if config.Scope.TenantID == "" || config.Scope.NodeID == "" || config.Scope.NamespaceID == "" ||
		!validPlanHash || config.Interval < 100*time.Millisecond ||
		config.ProbeMark == 0 || config.ProbeMark == config.EgressMark || len(config.Probes) == 0 ||
		config.Journal == "" || config.SigningKey == "" {
		return false
	}
	if len(config.authoritySigners()) == 0 {
		return false
	}
	for _, key := range config.AuthorityPublicKeys {
		if _, _, err := domain.NodeRecoveryPublicKey(key); err != nil {
			return false
		}
	}
	if config.AuthorityPublicKey != "" {
		if _, _, err := domain.NodeRecoveryPublicKey(config.AuthorityPublicKey); err != nil {
			return false
		}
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
	if config.OpenWrtPolicy && config.Executors.JournalDirectory != "" {
		return false
	}
	if config.NFTPath != "" && !config.OpenWrtPolicy {
		return false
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
	receiver *nodeControlSwitch
	client   v1.RoutedReceiptServiceClient
	send     func(context.Context, agent.EgressSwitchQueued) error
	out      *json.Encoder
	outMu    sync.Mutex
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
	groupRetries     map[string]egressSwitchRetry
	startupErr       error
	conflicts        map[string]domain.SignedEgressSwitchConflict
	conflictsMu      sync.Mutex
	followActivePlan bool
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
	var (
		program          domain.LinuxRoutedProgram
		dataplane        agent.SelectorDataplane
		followActivePlan bool
	)
	if config.OpenWrtPolicy {
		followActivePlan = config.PlanHash == ""
		activeHash, preparation, err := agent.ConfirmedOpenWrtPolicyProgramForScope(config.Scope, config.PlanHash)
		if err != nil {
			return nil, errors.New("no confirmed OpenWrt policy for this plan")
		}
		config.PlanHash = activeHash
		program = preparation.Candidate.Program.Routing
		if len(program.Selectors) == 0 {
			return nil, errors.New("the confirmed OpenWrt policy has no local selector")
		}
		dataplane = agent.OpenWrtSwitchDataplane{NFTPath: config.NFTPath, Preparation: preparation}
	} else {
		if config.Journal != config.Executors.JournalDirectory {
			return nil, errors.New("egress switch journal must be the routed executor journal")
		}
		// The confirmed program is read from the routed journal, so the switch
		// never invents a candidate list the node did not install.
		confirmedHash, err := config.Executors.SignedRoutedPlanHash()
		if err != nil || confirmedHash != config.PlanHash {
			return nil, errors.New("no confirmed routed program for this plan")
		}
		program, err = config.Executors.ConfirmedRoutedProgram(config.PlanHash)
		if err != nil || len(program.Selectors) == 0 {
			return nil, errors.New("the confirmed program has no local selector")
		}
		dataplane = agent.NFTSwitchDataplane{NFTPath: config.Executors.NFTPath, Tenant: config.Scope.TenantID,
			Leases: config.Executors.Leases, Program: program}
	}
	receiver, err := openNodeReceiptConnection(config.Receipt)
	if err != nil {
		return nil, err
	}
	client := v1.NewRoutedReceiptServiceClient(receiver)
	engine := agent.EgressSwitchEngine{JournalDirectory: config.Journal, TenantID: config.Scope.TenantID,
		NodeID: config.Scope.NodeID, NamespaceID: config.Scope.NamespaceID, Key: key,
		Dataplane: dataplane}
	engine.Observe = func(o domain.EgressSwitchObservation) {
		if o.Blocked {
			return
		}
		observability.ObserveEgressSwitch(config.Scope.TenantID, o.ToEgressID, o.FromEgressID, o.ToEgressID)
	}
	issued, startupErr := engine.LoadEgressSwitchDirectives(config.PlanHash)
	watch := &nodeEgressSwitchWatch{config: config, probes: probes, engine: engine, program: program, key: key,
		receiver: receiver, client: client, out: json.NewEncoder(out), issued: issued, startupErr: startupErr,
		followActivePlan: followActivePlan}
	watch.send = watch.record
	// Control plane switches are operational events: the operator sees which
	// site the node claims from and why it moved.
	receiver.SetOnSwitch(func(from, to, reason string) {
		watch.encode(map[string]string{"state": "control-plane-switched", "from": from, "to": to, "reason": reason})
		log.Printf("egress switch watch: control plane %s -> %s (%s)", from, to, reason)
	})
	return watch, nil
}

func (w *nodeEgressSwitchWatch) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		if w.receiver != nil {
			w.receiver.Close()
		}
	}()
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
	if w.startupErr != nil {
		w.encode(map[string]string{"state": "directive-load-deferred", "error": w.startupErr.Error()})
	}
	w.engine.Conflict = w.queueConflict
	w.engine.GroupResult = w.groupResult
	if _, err := w.engine.Resume(ctx, w.config.PlanHash, w.program); err != nil {
		w.encode(map[string]string{"state": "resume-deferred", "error": err.Error()})
	}
	// Operator directives are claimed in their own loop: a slow control plane
	// must never delay a local switch. The decision loop only reads what is
	// already persisted.
	workers.Go(func() { w.claimDirectives(ctx) })
	workers.Go(func() { w.reportRecords(ctx) })
	for ctx.Err() == nil {
		if w.followActivePlan {
			if activeHash, _, err := agent.ConfirmedOpenWrtPolicyProgramForScope(w.config.Scope, ""); err == nil && activeHash != w.config.PlanHash {
				w.encode(map[string]string{"state": "policy-plan-changed", "from": w.config.PlanHash, "to": activeHash})
				return nil
			}
		}
		now := time.Now()
		w.probes.probe(ctx, w.config.Scope.TenantID, machine, now)
		health := make(map[string]domain.EgressHealthState)
		for _, state := range machine.States() {
			health[state.EgressID] = state
		}
		states, count, err := w.reconcileRound(ctx, health, now)
		if err != nil && ctx.Err() == nil {
			w.encode(map[string]string{"state": "reconcile-deferred", "error": err.Error()})
		}
		w.emit(states, count)

		if !sleepOrDone(ctx, w.config.Interval) {
			return nil
		}
	}
	return nil
}

// reportRecords runs separately so an unavailable receiver cannot extend
// the decision interval for any group.
func (w *nodeEgressSwitchWatch) reportRecords(ctx context.Context) {
	for ctx.Err() == nil {
		if err := w.reportDrift(ctx); err != nil {
			w.encode(map[string]string{"state": "drift-deferred", "error": err.Error()})
		}
		// Delivery is best effort. The journal keeps records between retries
		// while the decision loop continues probing and switching.
		if _, err := w.engine.Deliver(ctx, w.config.PlanHash, w.send); err != nil && ctx.Err() != nil {
			return
		} else if err != nil {
			w.encode(map[string]string{"state": "report-deferred"})
		}
		// Retired records are visible, so refused evidence is never silent.
		if dead, err := w.engine.DeadLetter(w.config.PlanHash); err == nil {
			if len(dead) != w.deadLettered {
				w.deadLettered = len(dead)
				w.encode(struct {
					State string `json:"state"`
					Count int    `json:"count"`
				}{"report-dead-lettered", len(dead)})
			}
		}
		if !sleepOrDone(ctx, w.config.Interval) {
			return
		}
	}
}

type egressSwitchRetry struct {
	delay time.Duration
	until time.Time
}

func (w *nodeEgressSwitchWatch) reconcileRound(ctx context.Context, health map[string]domain.EgressHealthState, now time.Time) (map[string]domain.EgressSwitchState, int, error) {
	engine := w.engine
	engine.GroupReady = func(group string, now time.Time) bool {
		return !now.Before(w.groupRetries[group].until)
	}
	engine.GroupResult = w.groupResult
	directives, pins := w.directiveInputs(now)
	return engine.Reconcile(ctx, w.config.PlanHash, w.program, directives, pins, health, now)
}

func (w *nodeEgressSwitchWatch) groupResult(group string, now time.Time, err error) {
	if err == nil {
		delete(w.groupRetries, group)
		return
	}
	state := "group-reconcile-deferred"
	if errors.Is(err, agent.ErrEgressSwitchStateReset) {
		state = "group-state-reset"
	} else {
		if w.groupRetries == nil {
			w.groupRetries = make(map[string]egressSwitchRetry)
		}
		delay := nextEgressSwitchBackoff(w.groupRetries[group].delay, w.config.Interval)
		w.groupRetries[group] = egressSwitchRetry{delay: delay, until: now.Add(delay)}
	}
	w.encode(map[string]string{"state": state, "group": group, "error": err.Error()})
}

// nextEgressSwitchBackoff doubles the retry delay up to one minute, so a
// persistent transient failure does not spin.
func nextEgressSwitchBackoff(current, interval time.Duration) time.Duration {
	if current < interval {
		current = interval
	}
	limit := max(interval, time.Minute)
	if current >= limit/2 {
		return limit
	}
	return current * 2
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

// directiveInputs resolves mode, cap, and pin from the same directive snapshot
// and time. Expiry restores the configured group policy and releases the pin.
func (w *nodeEgressSwitchWatch) directiveInputs(now time.Time) (map[string]domain.EgressSwitchDirective, map[string]domain.EgressSwitchPin) {
	w.issuedMu.RLock()
	issued := w.issued
	w.issuedMu.RUnlock()
	directives := make(map[string]domain.EgressSwitchDirective, len(w.program.Selectors))
	pins := make(map[string]domain.EgressSwitchPin, len(w.config.Pins))
	for _, group := range w.program.Selectors {
		if command, ok := issued[group.ID]; ok && command.ValidAt(now) {
			directives[group.ID] = command.Directive
			if command.Pin != nil {
				pins[group.ID] = *command.Pin
			}
			continue
		}
		directive := w.config.Directives[group.ID]
		if directive == (domain.EgressSwitchDirective{}) {
			directive = domain.DefaultEgressSwitchDirective()
			if w.config.DefaultMode != "" {
				directive.Mode = w.config.DefaultMode
			}
		}
		directives[group.ID] = directive
	}
	for _, pin := range w.config.Pins {
		if _, known := directives[pin.GroupID]; !known {
			w.reportUnknownGroupPin(pin.GroupID)
			continue
		}
		if _, issued := issued[pin.GroupID]; !issued {
			pins[pin.GroupID] = pin
		}
	}
	return directives, pins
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
	w.encode(struct {
		State string `json:"state"`
		Group string `json:"group"`
	}{"pin-unknown-group", group})
}

// claimDirectives polls signed operator directives in the background. The
// decision loop never waits for this: a slow or offline control plane must not
// delay a local switch, and the loop reads only the persisted directives.
func (w *nodeEgressSwitchWatch) claimDirectives(ctx context.Context) {
	for ctx.Err() == nil {
		if err := w.claimDirective(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			w.encode(map[string]string{"state": "directive-report-deferred", "error": err.Error()})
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
	groups := make(map[string]bool, len(w.program.Selectors))
	for _, group := range w.program.Selectors {
		groups[group.ID] = true
	}
	receivedAt := time.Now().UTC()
	directives, err := w.engine.ApplyEgressSwitchDirectiveTrusted(ctx, w.config.PlanHash, signed, w.config.authoritySigners(), receivedAt, groups)
	var stale *agent.EgressSwitchStaleError
	if errors.As(err, &stale) {
		// The node already holds an equal or higher version, possibly from the
		// peer site. Report it so the issuing site renumbers instead of
		// re-offering the same stale directive every round.
		w.encode(map[string]any{"state": "directive-stale", "group": signed.Directive.GroupID,
			"version": signed.Directive.Version, "acceptedVersion": stale.Accepted})
		return w.reportDirective(ctx, response.GetDirective(), signed.Directive, domain.EgressSwitchDirectiveStale, stale.Accepted, receivedAt)
	}
	if err != nil {
		w.encode(map[string]string{"state": "directive-rejected", "group": signed.Directive.GroupID, "error": err.Error()})
		return nil
	}
	w.issuedMu.Lock()
	w.issued = directives
	w.issuedMu.Unlock()
	// Confirm the applied directive so the control plane knows it reached the
	// node. A failed confirmation is retried next round because the control
	// plane reissues until it is acknowledged.
	d := signed.Directive
	return w.reportDirective(ctx, response.GetDirective(), d, domain.EgressSwitchDirectiveApplied, d.Version, receivedAt)
}

// reportDirective sends the node's signed receipt, which always names the
// highest version the node has accepted for the group.
func (w *nodeEgressSwitchWatch) reportDirective(ctx context.Context, raw []byte, d domain.EgressSwitchGroupDirective,
	result string, accepted uint64, receivedAt time.Time,
) error {
	receipt, err := domain.SignEgressSwitchDirectiveReceipt(domain.EgressSwitchDirectiveReceipt{
		OperationID: d.OperationID, GroupID: d.GroupID, Version: d.Version, PlanHash: d.PlanHash,
		Result: result, AcceptedVersion: accepted, ReceivedAt: receivedAt,
	}, w.key)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	report, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	_, err = w.client.ReportEgressSwitchDirective(report, &v1.ReportEgressSwitchDirectiveRequest{
		Directive: raw, Receipt: encoded})
	return err
}

// queueConflict preserves the newest native mismatch per group until it can
// be reported, including mismatches repaired before the control plane is up.
func (w *nodeEgressSwitchWatch) queueConflict(conflict domain.SignedEgressSwitchConflict) {
	w.conflictsMu.Lock()
	defer w.conflictsMu.Unlock()
	if w.conflicts == nil {
		w.conflicts = make(map[string]domain.SignedEgressSwitchConflict)
	}
	w.conflicts[conflict.Conflict.GroupID] = conflict
}

func (w *nodeEgressSwitchWatch) reportDrift(ctx context.Context) error {
	w.conflictsMu.Lock()
	pending := maps.Clone(w.conflicts)
	w.conflictsMu.Unlock()
	for group, conflict := range pending {
		raw, err := json.Marshal(conflict)
		if err != nil {
			return err
		}
		report, cancel := context.WithTimeout(ctx, 4*time.Second)
		_, err = w.client.RecordEgressSwitchConflict(report, &v1.RecordEgressSwitchConflictRequest{SignedConflict: raw})
		cancel()
		if err != nil {
			return err
		}
		w.conflictsMu.Lock()
		if w.conflicts[group].Signature == conflict.Signature {
			delete(w.conflicts, group)
		}
		w.conflictsMu.Unlock()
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

// encode serializes output shared by the decision loop and directive polling.
func (w *nodeEgressSwitchWatch) encode(event any) error {
	w.outMu.Lock()
	defer w.outMu.Unlock()
	err := w.out.Encode(event)
	if err != nil {
		log.Printf("egress switch watch output failed: %v", err)
	}
	return err
}

func (w *nodeEgressSwitchWatch) emit(states map[string]domain.EgressSwitchState, queued int) error {
	if queued == 0 {
		return nil
	}
	var failures error
	for group, state := range states {
		if err := w.encode(struct {
			Group    string `json:"group"`
			Position uint32 `json:"position"`
			Blocked  bool   `json:"blocked"`
		}{group, uint32(state.Position), state.Blocked}); err != nil {
			w.groupResult(group, time.Now(), err)
			failures = errors.Join(failures, err)
		}
	}
	return failures
}
