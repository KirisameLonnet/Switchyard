// Package dnsgate implements answer-before-route prevention. Policy and native
// mutations stay in the agent/adapter; this package owns DNS wire semantics.
package dnsgate

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrUnverified = errors.New("DNS answer lacks current policy or native routing evidence")

type Session interface {
	Policy() domain.OpenWrtDNSPolicy
	Admit(context.Context, []domain.DNSGroupVersion, []netip.Addr) (time.Time, error)
	Close()
}

type Gate struct {
	Begin    func(context.Context, netip.Addr) (Session, error)
	Exchange func(context.Context, netip.AddrPort, []byte) ([]byte, error)
	// Bind builds the exchange for a class whose upstream sockets carry a
	// egress mark. A bound policy with no Bind, or a Bind error, answers SERVFAIL;
	// it never uses Exchange as a fallback.
	Bind func(binding domain.DNSClassUpstreamBinding, sink *domain.DNSClassSink) (ExchangeFunc, error)
	// OnUpstreamFailure observes every failed upstream exchange: the endpoint, whether
	// the socket was bound, and the cause. It must not block.
	OnUpstreamFailure func(ctx context.Context, upstream netip.AddrPort, bound bool, err error)
}

func (g Gate) Answer(ctx context.Context, client netip.Addr, raw []byte) []byte {
	var request dnsmessage.Message
	if request.Unpack(raw) != nil || request.Response || request.OpCode != 0 || len(request.Questions) != 1 ||
		request.Questions[0].Class != dnsmessage.ClassINET || len(request.Answers)+len(request.Authorities) != 0 {
		return failure(raw, request, dnsmessage.RCodeFormatError)
	}
	if g.Begin == nil || g.Exchange == nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	s, err := g.Begin(ctx, client)
	if err != nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	defer s.Close()
	policy := s.Policy()
	if policy.Gate == nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	match := func(names []string) ([]domain.DNSGroupVersion, error) {
		var groups []domain.DNSGroupVersion
		for _, group := range policy.DomainGroups() {
			matcher, err := compiler.NewDNSDomainMatcher(group)
			if err != nil {
				return nil, err
			}
			for _, name := range names {
				if name == "." {
					continue
				}
				yes, err := matchesQuestionName(matcher, name)
				if err != nil {
					return nil, err
				}
				if yes {
					groups = append(groups, group.Version)
					break
				}
			}
		}
		return groups, nil
	}
	question := request.Questions[0]
	groups, err := match([]string{question.Name.String()})
	if err != nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	protected := len(groups) != 0
	var response dnsmessage.Message
	var responseWire []byte
	var addresses []netip.Addr
	for attempt := 0; attempt < 2; attempt++ {
		upstream := policy.Gate.Upstream
		if protected {
			upstream = policy.Gate.ProtectedUpstream
		}
		exchange, bound, err := g.exchangeFor(policy.Gate, protected, groups)
		var answer []byte
		if err == nil {
			answer, err = exchange(ctx, upstream, raw)
		}
		responseWire = answer
		if err != nil {
			g.upstreamFailed(ctx, upstream, bound, err)
		}
		if err != nil || response.Unpack(answer) != nil || !response.Response || response.Truncated || response.ID != request.ID || response.OpCode != request.OpCode ||
			len(response.Questions) != 1 || !sameQuestion(question, response.Questions[0]) {
			return failure(raw, request, dnsmessage.RCodeServerFailure)
		}
		names, records, addrs, err := answerChain(question.Name.String(), response.Answers)
		if err != nil {
			return failure(raw, request, dnsmessage.RCodeServerFailure)
		}
		groups, err = match(names)
		if err != nil {
			return failure(raw, request, dnsmessage.RCodeServerFailure)
		}
		// A CNAME into a protected group is re-resolved by its explicitly
		// selected recursive endpoint before any answer can be released.
		if !protected && len(groups) != 0 {
			protected = true
			continue
		}
		if protected && len(groups) == 0 {
			return failure(raw, request, dnsmessage.RCodeServerFailure)
		}
		addresses = addrs
		if protected {
			if question.Type != dnsmessage.TypeA && question.Type != dnsmessage.TypeAAAA && question.Type != dnsmessage.TypeCNAME {
				return failure(raw, request, dnsmessage.RCodeServerFailure)
			}
			response.Answers = records
			response.Authorities, response.Additionals = nil, nil
			response.AuthenticData = false // TTL changes are not DNSSEC proofs.
		}
		break
	}
	// Even negative/unprotected answers require the same installed generation
	// to remain valid. The adapter sees an empty mutation for those cases.
	expires, err := s.Admit(ctx, groups, addresses)
	if err != nil || ctx.Err() != nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	if !protected {
		return responseWire
	}
	if protected {
		remaining := time.Until(expires) / time.Second
		if remaining < 1 {
			return failure(raw, request, dnsmessage.RCodeServerFailure)
		}
		for i := range response.Answers {
			response.Answers[i].Header.TTL = min(response.Answers[i].Header.TTL, uint32(remaining))
		}
	}
	packed, err := response.Pack()
	if err != nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	return packed
}

// DNS service labels may contain underscores although intent domain names
// use strict IDNA host names. Keep label-boundary suffix protection without
// inventing a different host name or rejecting ordinary SRV/TXT queries.
func matchesQuestionName(matcher *compiler.DNSDomainMatcher, name string) (bool, error) {
	matched, err := matcher.MatchesName(name)
	if err == nil || !strings.Contains(name, "_") {
		return matched, err
	}
	canonical := strings.ToLower(strings.TrimSuffix(name, "."))
	if len(canonical) == 0 || len(canonical) > 253 {
		return false, ErrUnverified
	}
	for _, label := range strings.Split(canonical, ".") {
		if len(label) == 0 || len(label) > 63 || strings.ContainsFunc(label, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') }) {
			return false, ErrUnverified
		}
	}
	match := func(pattern domain.DNSDomainPattern) bool {
		return canonical == pattern.Name || pattern.Kind == domain.DNSSuffix && strings.HasSuffix(canonical, "."+pattern.Name)
	}
	group := matcher.Group()
	return slices.ContainsFunc(group.Include, match) && !slices.ContainsFunc(group.Exclude, match), nil
}

func sameQuestion(a, b dnsmessage.Question) bool {
	return strings.EqualFold(a.Name.String(), b.Name.String()) && a.Type == b.Type && a.Class == b.Class
}

func answerChain(query string, answers []dnsmessage.Resource) ([]string, []dnsmessage.Resource, []netip.Addr, error) {
	if len(answers) > 512 {
		return nil, nil, nil, ErrUnverified
	}
	names := []string{strings.ToLower(query)}
	for hop := 0; ; hop++ {
		current, next := names[len(names)-1], ""
		for _, rr := range answers {
			if !strings.EqualFold(rr.Header.Name.String(), current) {
				continue
			}
			if cn, ok := rr.Body.(*dnsmessage.CNAMEResource); ok {
				value := strings.ToLower(cn.CNAME.String())
				if next != "" && next != value {
					return nil, nil, nil, ErrUnverified
				}
				next = value
			}
		}
		if next == "" {
			break
		}
		if hop == 15 || slices.Contains(names, next) {
			return nil, nil, nil, ErrUnverified
		}
		names = append(names, next)
	}
	var records []dnsmessage.Resource
	var addresses []netip.Addr
	for _, rr := range answers {
		if !slices.Contains(names, strings.ToLower(rr.Header.Name.String())) {
			continue
		}
		if rr.Header.Class != dnsmessage.ClassINET {
			return nil, nil, nil, ErrUnverified
		}
		var addr netip.Addr
		switch value := rr.Body.(type) {
		case *dnsmessage.AResource:
			addr = netip.AddrFrom4(value.A)
		case *dnsmessage.AAAAResource:
			addr = netip.AddrFrom16(value.AAAA)
		case *dnsmessage.CNAMEResource:
		default:
			continue
		}
		records = append(records, rr)
		if addr.IsValid() && !slices.Contains(addresses, addr) {
			addresses = append(addresses, addr)
		}
	}
	return names, records, addresses, nil
}

func failure(raw []byte, request dnsmessage.Message, code dnsmessage.RCode) []byte {
	id := request.ID
	if len(raw) >= 2 {
		id = uint16(raw[0])<<8 | uint16(raw[1])
	}
	response := dnsmessage.Message{Header: dnsmessage.Header{ID: id, Response: true, RecursionDesired: request.RecursionDesired, RecursionAvailable: true, RCode: code}}
	if len(request.Questions) == 1 {
		response.Questions = request.Questions
	}
	packed, _ := response.Pack()
	return packed
}

func (g Gate) upstreamFailed(ctx context.Context, upstream netip.AddrPort, bound bool, err error) {
	if g.OnUpstreamFailure != nil {
		g.OnUpstreamFailure(ctx, upstream, bound, err)
	}
}

// exchangeFor picks the transport of one upstream query. Only protected
// queries of a class with a binding are marked; every other query keeps the
// ordinary exchange. A bound class never falls back to the ordinary exchange:
// missing platform support, a refused mark or two classes with different marks
// is an error, which the caller turns into SERVFAIL.
func (g Gate) exchangeFor(gate *domain.OpenWrtDNSGate, protected bool, groups []domain.DNSGroupVersion) (ExchangeFunc, bool, error) {
	if !protected {
		return g.Exchange, false, nil
	}
	var matched []domain.DNSClassUpstreamBinding
	for _, binding := range gate.UpstreamBindings {
		if slices.Contains(groups, binding.Group) && !slices.ContainsFunc(matched, func(b domain.DNSClassUpstreamBinding) bool { return b.Mark == binding.Mark }) {
			matched = append(matched, binding)
		}
	}
	switch {
	case len(matched) == 0:
		return g.Exchange, false, nil
	case len(matched) > 1:
		return nil, true, ErrUnverified
	case g.Bind == nil:
		return nil, true, ErrBindingUnsupported
	}
	exchange, err := g.Bind(matched[0], gate.UpstreamSink)
	if err == nil && exchange == nil {
		err = ErrBindingUnsupported
	}
	return exchange, true, err
}
