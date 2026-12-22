//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"errors"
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
	rec, err := readOpenWrtPolicyRecord(j)
	if err != nil {
		return openWrtPolicyRecord{}, err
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
			cancel()
			if err == nil && rules != r.Result.Rules {
				err = openwrt.ErrFW4RoutedReadback
			}
			v.mu.Lock()
			v.lastErr = err
			if err != nil {
				// A transient double-read race (e.g. nft set element added while
				// observing) does not invalidate an otherwise fresh verification;
				// real policy/binding/lease errors still fail closed immediately,
				// and persistent failures expire at dnsGateVerifyTTL.
				transient := errors.Is(err, openwrt.ErrChanged) || errors.Is(err, openwrt.ErrObservation)
				if !transient || !v.valid || time.Since(v.verifiedAt) >= dnsGateVerifyTTL {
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

type openWrtDNSGateSession struct {
	record   openWrtPolicyRecord
	journal  *nodeJournal
	verifier *dnsGateVerifier
}

func (s *openWrtDNSGateSession) Policy() domain.OpenWrtDNSPolicy {
	return *s.record.Plan.Preparation.Candidate.Program.DNS
}
func (s *openWrtDNSGateSession) Close() {
	if s.journal != nil {
		s.journal.close()
		s.journal = nil
	}
}
func (s *openWrtDNSGateSession) Admit(ctx context.Context, groups []domain.DNSGroupVersion, addresses []netip.Addr) (time.Time, error) {
	j, err := openNodeJournalShared(ctx, openWrtFW4JournalDir)
	if err != nil {
		slog.Warn("DNS gate admit journal open failed", "err", err)
		return time.Time{}, err
	}
	s.journal = j
	current, err := s.verifier.readPolicyRecord(j)
	if err != nil || current.Phase != "verified" || current.Permit != s.record.Permit || current.BootID != s.record.BootID ||
		current.Result == nil || *current.Result != *s.record.Result {
		slog.Warn("DNS gate admit rejected journal record", "err", err, "phase", current.Phase)
		return time.Time{}, dnsgate.ErrUnverified
	}
	if err := s.verifier.check(ctx, current); err != nil {
		slog.Warn("DNS gate admit policy check failed", "err", err)
		return time.Time{}, err
	}
	if len(groups) > 0 {
		s.verifier.admitMu.Lock()
		defer s.verifier.admitMu.Unlock()
	}
	expires, err := openwrt.AdmitDNSGateAnswerVerified(ctx, current.Plan.Preparation, groups, addresses)
	if err != nil {
		slog.Warn("DNS gate admit failed", "err", err)
	}
	return expires, err
}

// ServeOpenWrtDNSGate consumes only the verified installation journal written
// by the authorized node executor. Listen is operational placement, not a
// second source of policy intent.
func ServeOpenWrtDNSGate(ctx context.Context, listen netip.AddrPort) error {
	if err := rebuildDNSClassSink(ctx, listen); err != nil {
		return err
	}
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
		if err != nil || r.Phase != "verified" || r.Result == nil {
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
	gate := dnsgate.Gate{Exchange: dnsgate.Exchange,
		Bind: func(binding domain.DNSClassUpstreamBinding, sink *domain.DNSClassSink) (dnsgate.ExchangeFunc, error) {
			openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			j, err := openNodeJournalShared(openCtx, openWrtFW4JournalDir)
			cancel()
			if err != nil {
				slog.Warn("DNS gate bind journal open failed", "err", err)
				return nil, err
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
			slog.Warn("DNS gate upstream exchange failed", "upstream", upstream, "bound", bound, "total", failures.Count(), "error", err)
		}}
	gate.Begin = func(ctx context.Context, client netip.Addr) (dnsgate.Session, error) {
		j, err := openNodeJournalShared(ctx, openWrtFW4JournalDir)
		if err != nil {
			slog.Warn("DNS gate begin journal open failed", "err", err)
			return nil, err
		}
		r, err := verifier.readPolicyRecord(j)
		j.close()
		if err != nil || r.Phase != "verified" {
			return nil, dnsgate.ErrUnverified
		}
		dns := r.Plan.Preparation.Candidate.Program.DNS
		if dns == nil || dns.Gate == nil || dns.Gate.Listen != listen {
			return nil, dnsgate.ErrUnverified
		}
		// A loopback forwarder is explicitly aggregate scope. Its address is
		// never substituted for a client subject or ingress identity.
		known := slices.Contains(dns.Gate.Forwarders, client)
		for _, prefix := range dns.ClientNetworks {
			known = known || prefix.Contains(client)
		}
		if !known {
			return nil, dnsgate.ErrUnverified
		}
		if err := verifier.check(ctx, r); err != nil {
			slog.Warn("DNS gate begin policy check failed", "err", err)
			return nil, err
		}
		return &openWrtDNSGateSession{record: r, verifier: verifier}, nil
	}
	return dnsgate.Serve(ctx, listen, gate)
}
