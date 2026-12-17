package dnsgate

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"switchyard/internal/domain"
)

func boundFixture(t *testing.T) (*testSession, Gate, []byte) {
	s, g, raw := gateFixture(t)
	s.policy.Gate.UpstreamBindings = []domain.DNSClassUpstreamBinding{{Group: s.policy.Group.Version, Mark: 0x5100, Mask: 0xff00}}
	return s, g, raw
}

func servfail(t *testing.T, wire []byte) {
	t.Helper()
	var reply dnsmessage.Message
	if reply.Unpack(wire) != nil || reply.RCode != dnsmessage.RCodeServerFailure || len(reply.Answers) != 0 {
		t.Fatalf("expected SERVFAIL without answers: %+v", reply)
	}
}

func TestBoundGateUsesBoundExchangeNotPlainExchange(t *testing.T) {
	_, g, raw := boundFixture(t)
	plain := g.Exchange
	g.Exchange = func(context.Context, netip.AddrPort, []byte) ([]byte, error) {
		t.Error("a bound policy used the unbound exchange")
		return nil, ErrUnverified
	}
	var mark uint32
	g.Bind = func(b domain.DNSClassUpstreamBinding, _ *domain.DNSClassSink) (ExchangeFunc, error) {
		mark = b.Mark
		return plain, nil
	}
	var reply dnsmessage.Message
	if reply.Unpack(g.Answer(context.Background(), netip.MustParseAddr("192.0.2.2"), raw)) != nil || reply.RCode != dnsmessage.RCodeSuccess || mark != 0x5100 {
		t.Fatalf("bound exchange not used: mark %#x %+v", mark, reply)
	}
}

func TestBoundGateFailsClosedAndCountsFailures(t *testing.T) {
	cause := errors.New("network is unreachable")
	for name, setup := range map[string]func(*Gate){
		"upstream unreachable": func(g *Gate) {
			g.Bind = func(domain.DNSClassUpstreamBinding, *domain.DNSClassSink) (ExchangeFunc, error) {
				return func(context.Context, netip.AddrPort, []byte) ([]byte, error) { return nil, cause }, nil
			}
		},
		"no bind support": func(g *Gate) { g.Bind = nil },
		"bind refused": func(g *Gate) {
			g.Bind = func(domain.DNSClassUpstreamBinding, *domain.DNSClassSink) (ExchangeFunc, error) {
				return nil, ErrBindingUnsupported
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, g, raw := boundFixture(t)
			var failures FailureCounter
			var sawBound bool
			g.OnUpstreamFailure = func(_ context.Context, _ netip.AddrPort, bound bool, err error) {
				failures.Add()
				sawBound = bound
				if err == nil {
					t.Error("failure reported without a cause")
				}
			}
			setup(&g)
			servfail(t, g.Answer(context.Background(), netip.MustParseAddr("192.0.2.2"), raw))
			if failures.Count() != 1 || !sawBound {
				t.Fatalf("failure not counted as bound: %d", failures.Count())
			}
		})
	}
}

func TestUnprotectedQueriesIgnoreBinding(t *testing.T) {
	s, g, _ := boundFixture(t)
	_ = s
	g.Bind = func(domain.DNSClassUpstreamBinding, *domain.DNSClassSink) (ExchangeFunc, error) {
		t.Error("an unprotected query was bound")
		return nil, ErrBindingUnsupported
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 9}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("ordinary.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, _ := q.Pack()
	var used netip.AddrPort
	g.Exchange = func(_ context.Context, endpoint netip.AddrPort, _ []byte) ([]byte, error) {
		used = endpoint
		r := q
		r.Response = true
		return r.Pack()
	}
	var reply dnsmessage.Message
	if reply.Unpack(g.Answer(context.Background(), netip.MustParseAddr("192.0.2.2"), raw)) != nil || reply.RCode != dnsmessage.RCodeSuccess || used != s.policy.Gate.Upstream {
		t.Fatalf("ordinary resolution changed: %v %+v", used, reply)
	}
}
