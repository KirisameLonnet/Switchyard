//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/dnsgate"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

const (
	dnsGateVerifyTTL     = 45 * time.Second
	dnsGateRefreshPeriod = 15 * time.Second
	dnsGateRetryPeriod   = 2 * time.Second
	dnsGateLogPeriod     = 10 * time.Second
)

type dnsGateVerifier struct {
	mu           sync.Mutex
	admitMu      sync.Mutex
	parentCtx    context.Context
	observe      func(context.Context, openwrt.PolicyPreparation) (openwrt.FW4RoutedInstallationObservation, error)
	inFlight     chan struct{}
	lastErr      error
	valid        bool
	permit       domain.InitialBlockPermit
	bootID       string
	result       OpenWrtRoutedResult
	verifiedAt   time.Time
	recordValid  bool
	recordSHA256 [sha256.Size]byte
	record       openWrtPolicyRecord
	looseSHA256  [sha256.Size]byte
	loose        *openWrtPolicyRecord
}

func (v *dnsGateVerifier) readPolicyRecord(j *nodeJournal) (openWrtPolicyRecord, error) {
	raw, found, err := j.readRawRecord(openWrtPolicyRecordName, openWrtFW4RecordLimit)
	if err != nil || !found {
		return openWrtPolicyRecord{}, err
	}
	sum := sha256.Sum256(raw)
	v.mu.Lock()
	if v.recordValid && v.recordSHA256 == sum {
		rec := v.record
		v.mu.Unlock()
		return rec, nil
	}
	v.mu.Unlock()
	// Decode the bytes that were hashed: an unlocked reader may see the file
	// replaced before a second read.
	var rec openWrtPolicyRecord
	if decodeJournalRecord(raw, &rec) != nil || !rec.valid() {
		return openWrtPolicyRecord{}, ErrJournal
	}
	v.mu.Lock()
	v.recordValid = true
	v.recordSHA256 = sum
	v.record = rec
	v.mu.Unlock()
	return rec, nil
}

func (v *dnsGateVerifier) isValid() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.valid && time.Since(v.verifiedAt) < dnsGateVerifyTTL
}

func (v *dnsGateVerifier) check(ctx context.Context, r openWrtPolicyRecord) error {
	if r.Result == nil {
		return dnsgate.ErrUnverified
	}
	v.mu.Lock()
	if v.valid && time.Since(v.verifiedAt) < dnsGateVerifyTTL &&
		v.permit == r.Permit && v.bootID == r.BootID && v.result == *r.Result {
		v.mu.Unlock()
		return nil
	}
	v.mu.Unlock()
	return v.refresh(ctx, r, false)
}

// refresh deduplicates concurrent policy checks into a single in-flight
// verification running under the server's detached parent context so expiring
// per-request deadlines cannot cancel or starve recovery.
func (v *dnsGateVerifier) refresh(waitCtx context.Context, r openWrtPolicyRecord, force bool) error {
	if r.Result == nil {
		return dnsgate.ErrUnverified
	}
	v.mu.Lock()
	if !force && v.valid && time.Since(v.verifiedAt) < dnsGateRefreshPeriod &&
		v.permit == r.Permit && v.bootID == r.BootID && v.result == *r.Result {
		v.mu.Unlock()
		return nil
	}
	ch := v.inFlight
	if ch == nil {
		ch = make(chan struct{})
		v.inFlight = ch
		baseCtx := v.parentCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		observe := v.observe
		if observe == nil {
			observe = openwrt.ObservePolicyRuntime
		}
		go func() {
			checkCtx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
			rules, err := observe(checkCtx, r.Plan.Preparation)
			// Running out of time shows neither the old state nor a change.
			unfinished := err != nil && checkCtx.Err() != nil
			cancel()
			if err == nil && rules != r.Result.Rules {
				err = openwrt.ErrFW4RoutedReadback
			}
			v.mu.Lock()
			v.lastErr = err
			if err != nil {
				// Only two disagreeing reads inside one observation (e.g. an nft
				// element added while observing) or an observation that did not
				// finish keep a still-fresh verification, until dnsGateVerifyTTL.
				// Drift, failed commands and everything else mean the state cannot
				// be confirmed and fail closed immediately.
				grace := unfinished || openwrt.IsObservationRace(err)
				if !grace || !v.valid || time.Since(v.verifiedAt) >= dnsGateVerifyTTL {
					v.valid = false
				}
			} else {
				v.valid = true
				v.permit = r.Permit
				v.bootID = r.BootID
				v.result = *r.Result
				v.verifiedAt = time.Now()
			}
			v.inFlight = nil
			close(ch)
			v.mu.Unlock()
		}()
	}
	v.mu.Unlock()
	select {
	case <-ch:
		v.mu.Lock()
		err := v.lastErr
		if err == nil && !(v.valid && v.permit == r.Permit && v.bootID == r.BootID && v.result == *r.Result) {
			err = dnsgate.ErrUnverified
		}
		v.mu.Unlock()
		return err
	case <-waitCtx.Done():
		return waitCtx.Err()
	}
}

// openWrtDNSGate opens one session per query over the installation journal.
type openWrtDNSGate struct {
	journal  string
	listen   netip.AddrPort
	verifier *dnsGateVerifier
}

// dnsGatePhaseUnreadable marks a record that may classify names but is never
// accepted as proof of an installation.
const dnsGatePhaseUnreadable = "unreadable"

// readUnprovenRecord decodes a record that failed the strict check, such as one
// a newer version wrote while this process kept running, so that names added by
// it are protected here as well.
func (v *dnsGateVerifier) readUnprovenRecord(j *nodeJournal) *openWrtPolicyRecord {
	raw, found, err := j.readRawRecord(openWrtPolicyRecordName, openWrtFW4RecordLimit)
	if err != nil || !found {
		return nil
	}
	sum := sha256.Sum256(raw)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.looseSHA256 != sum {
		v.looseSHA256, v.loose = sum, nil
		var record openWrtPolicyRecord
		if json.Unmarshal(raw, &record) == nil {
			record.Phase = dnsGatePhaseUnreadable
			v.loose = &record
		}
	}
	return v.loose
}

// peekPolicyRecord reads the record that classifies names. It takes no lock,
// because an installation holds the lock until it is confirmed, and it falls
// back to the last record read, joined with whatever the unreadable one still
// names. Protected names are always verified afterwards.
func (g openWrtDNSGate) peekPolicyRecord() (openWrtPolicyRecord, error) {
	var record openWrtPolicyRecord
	var unproven *openWrtPolicyRecord
	j, err := peekNodeJournal(g.journal)
	if err == nil {
		defer j.close()
		// A record replaced between open and stat has no link left; read again.
		for range 2 {
			if record, err = g.verifier.readPolicyRecord(j); err == nil {
				return record, nil
			}
		}
		unproven = g.verifier.readUnprovenRecord(j)
	}
	g.verifier.mu.Lock()
	defer g.verifier.mu.Unlock()
	switch {
	case g.verifier.recordValid && unproven != nil:
		record = g.verifier.record
		record.Phase, record.Previous = dnsGatePhaseUnreadable, unproven
		return record, nil
	case g.verifier.recordValid:
		return g.verifier.record, nil
	case unproven != nil:
		return *unproven, nil
	}
	return record, err
}

// dnsGateClassification is the policy that decides which names are protected.
// While an installation is not verified, either side of the change may be live,
// so the names of both are protected and the clients of both are served.
func dnsGateClassification(r openWrtPolicyRecord, listen netip.AddrPort) (domain.OpenWrtDNSPolicy, bool) {
	var result domain.OpenWrtDNSPolicy
	found := false
	for side := &r; side != nil; side = side.Previous {
		policy := side.Plan.Preparation.Candidate.Program.DNS
		if policy == nil || policy.Gate == nil || policy.Gate.Listen != listen {
			continue
		}
		if !found {
			result, found = *policy, true
			gate := *policy.Gate
			gate.Forwarders = slices.Clone(gate.Forwarders)
			result.Gate, result.ClientNetworks = &gate, slices.Clone(policy.ClientNetworks)
			result.AdditionalGroups = slices.Clone(policy.AdditionalGroups)
			continue
		}
		result.AdditionalGroups = append(result.AdditionalGroups, policy.DomainGroups()...)
		result.ClientNetworks = append(result.ClientNetworks, policy.ClientNetworks...)
		result.Gate.Forwarders = append(result.Gate.Forwarders, policy.Gate.Forwarders...)
	}
	return result, found
}

func (g openWrtDNSGate) begin(_ context.Context, client netip.Addr) (dnsgate.Session, error) {
	refuse := func(reason dnsgate.Reason, err error) (dnsgate.Session, error) {
		return nil, &dnsgate.Rejection{Reason: reason, Err: err}
	}
	r, err := g.peekPolicyRecord()
	if err != nil {
		return refuse(dnsgate.ReasonBeginJournal, err)
	}
	dns, found := dnsGateClassification(r, g.listen)
	if !found {
		return refuse(dnsgate.ReasonBeginPolicy, fmt.Errorf("%w: no gate policy for %s", dnsgate.ErrUnverified, g.listen))
	}
	// A loopback forwarder is explicitly aggregate scope. Its address is
	// never substituted for a client subject or ingress identity.
	known := slices.Contains(dns.Gate.Forwarders, client)
	for _, prefix := range dns.ClientNetworks {
		known = known || prefix.Contains(client)
	}
	if !known {
		return refuse(dnsgate.ReasonBeginSource, fmt.Errorf("%w: source %s is not registered", dnsgate.ErrUnverified, client))
	}
	return &openWrtDNSGateSession{path: g.journal, policy: dns, record: r, verifier: g.verifier}, nil
}

type openWrtDNSGateSession struct {
	path     string
	policy   domain.OpenWrtDNSPolicy
	record   openWrtPolicyRecord
	journal  *nodeJournal
	verifier *dnsGateVerifier
}

func (s *openWrtDNSGateSession) Policy() domain.OpenWrtDNSPolicy { return s.policy }
func (s *openWrtDNSGateSession) Close() {
	if s.journal != nil {
		s.journal.close()
		s.journal = nil
	}
}

// lockedRecord returns the locked journal and its record if it still is the
// verified installation that classified this query.
func (s *openWrtDNSGateSession) lockedRecord(ctx context.Context) (*nodeJournal, openWrtPolicyRecord, error) {
	// An unfinished installation holds the lock; do not wait for it.
	if s.record.Phase != "verified" || s.record.Result == nil {
		return nil, openWrtPolicyRecord{}, &dnsgate.Rejection{Reason: dnsgate.ReasonVerifyPhase, Err: fmt.Errorf("%w: phase %q", dnsgate.ErrUnverified, s.record.Phase)}
	}
	j, err := openNodeJournalShared(ctx, s.path)
	if err != nil {
		return nil, openWrtPolicyRecord{}, &dnsgate.Rejection{Reason: dnsgate.ReasonVerifyJournal, Err: err}
	}
	current, err := s.verifier.readPolicyRecord(j)
	if err != nil {
		j.close()
		return nil, openWrtPolicyRecord{}, &dnsgate.Rejection{Reason: dnsgate.ReasonVerifyJournal, Err: err}
	}
	if current.Phase != "verified" || current.Permit != s.record.Permit || current.BootID != s.record.BootID ||
		current.Result == nil || *current.Result != *s.record.Result {
		j.close()
		return nil, openWrtPolicyRecord{}, &dnsgate.Rejection{Reason: dnsgate.ReasonVerifyPhase, Err: fmt.Errorf("%w: phase %q, record changed", dnsgate.ErrUnverified, current.Phase)}
	}
	return j, current, nil
}

func (s *openWrtDNSGateSession) Verify(ctx context.Context) error {
	j, current, err := s.lockedRecord(ctx)
	if err != nil {
		return err
	}
	j.close()
	return s.verifier.check(ctx, current)
}

// Admit keeps the journal locked until Close, so that the installation cannot
// change between the proof and the released answer.
func (s *openWrtDNSGateSession) Admit(ctx context.Context, groups []domain.DNSGroupVersion, addresses []netip.Addr) (time.Time, error) {
	j, current, err := s.lockedRecord(ctx)
	if err != nil {
		return time.Time{}, err
	}
	s.journal = j
	if err := s.verifier.check(ctx, current); err != nil {
		return time.Time{}, err
	}
	if len(groups) > 0 {
		s.verifier.admitMu.Lock()
		defer s.verifier.admitMu.Unlock()
	}
	return openwrt.AdmitDNSGateAnswerVerified(ctx, current.Plan.Preparation, groups, addresses)
}

// ServeOpenWrtDNSGate consumes only the verified installation journal written
// by the authorized node executor. Listen is operational placement, not a
// second source of policy intent.
func ServeOpenWrtDNSGate(ctx context.Context, listen netip.AddrPort) error {
	// Without its sink a class query is refused when it is bound, so a failed
	// rebuild is retried below instead of stopping resolution for every name.
	sinkErr := rebuildDNSClassSink(ctx, openWrtFW4JournalDir, listen)
	verifier := &dnsGateVerifier{parentCtx: ctx}
	warmVerify := func() {
		openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		j, err := openNodeJournalShared(openCtx, openWrtFW4JournalDir)
		cancel()
		if err != nil {
			slog.Warn("DNS gate periodic journal open failed", "err", err)
			return
		}
		r, err := verifier.readPolicyRecord(j)
		j.close()
		if err != nil {
			slog.Warn("DNS gate installation record is unreadable", "err", err)
			return
		}
		if r.Phase != "verified" || r.Result == nil {
			return
		}
		dns := r.Plan.Preparation.Candidate.Program.DNS
		if dns == nil || dns.Gate == nil || dns.Gate.Listen != listen {
			return
		}
		if err := verifier.refresh(ctx, r, true); err != nil {
			slog.Warn("DNS gate periodic policy check failed", "err", err)
		}
	}
	go func() {
		for {
			if sinkErr != nil {
				if !errors.Is(sinkErr, errDNSClassSinkPending) {
					slog.Warn("DNS gate class sink rebuild failed", "err", sinkErr)
				}
				sinkErr = rebuildDNSClassSink(ctx, openWrtFW4JournalDir, listen)
			}
			warmVerify()
			delay := dnsGateRefreshPeriod
			if !verifier.isValid() {
				delay = dnsGateRetryPeriod
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	var failures dnsgate.FailureCounter
	limiter := dnsgate.NewLogLimiter(dnsGateLogPeriod)
	gate := dnsgate.Gate{Exchange: dnsgate.Exchange,
		Bind: func(binding domain.DNSClassUpstreamBinding, sink *domain.DNSClassSink) (dnsgate.ExchangeFunc, error) {
			openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			j, err := openNodeJournalShared(openCtx, openWrtFW4JournalDir)
			cancel()
			if err != nil {
				return nil, fmt.Errorf("DNS gate bind journal open: %w", err)
			}
			r, err := verifier.readPolicyRecord(j)
			j.close()
			if err != nil || r.Phase != "verified" {
				return nil, dnsgate.ErrUnverified
			}
			dns := r.Plan.Preparation.Candidate.Program.DNS
			if dns == nil || dns.Gate == nil || dns.Gate.UpstreamSink == nil || sink == nil || *dns.Gate.UpstreamSink != *sink {
				return nil, dnsgate.ErrUnverified
			}
			marks, err := compiler.OpenWrtDNSClassMarks(r.Plan.Preparation.Candidate.Program)
			if err != nil {
				return nil, err
			}
			return openwrt.BindDNSClassWithMarks(binding, sink, marks)
		},
		OnUpstreamFailure: func(_ context.Context, upstream netip.AddrPort, bound bool, err error) {
			failures.Add()
			if _, log := limiter.Observe("upstream"); log {
				slog.Warn("DNS gate upstream exchange failed", "upstream", upstream, "bound", bound, "total", failures.Count(), "error", err)
			}
		},
		OnReject: func(_ context.Context, reason dnsgate.Reason, err error) {
			if total, log := limiter.Observe(reason); log {
				slog.Warn("DNS gate refused", "reason", reason, "total", total, "error", err)
			}
		}}
	gate.Begin = openWrtDNSGate{journal: openWrtFW4JournalDir, listen: listen, verifier: verifier}.begin
	return dnsgate.Serve(ctx, listen, gate)
}
