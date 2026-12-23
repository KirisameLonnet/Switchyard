package dnsgate

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type testSession struct {
	policy domain.OpenWrtDNSPolicy
	admit  func([]domain.DNSGroupVersion, []netip.Addr) (time.Time, error)
	verify func(context.Context) error
	closed bool
}

func (s *testSession) Policy() domain.OpenWrtDNSPolicy { return s.policy }
func (s *testSession) Close()                          { s.closed = true }
func (s *testSession) Verify(ctx context.Context) error {
	if s.verify == nil {
		return nil
	}
	return s.verify(ctx)
}
func (s *testSession) Admit(_ context.Context, g []domain.DNSGroupVersion, a []netip.Addr) (time.Time, error) {
	return s.admit(g, a)
}

func gateFixture(t *testing.T) (*testSession, Gate, []byte) {
	t.Helper()
	m, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "lib", GroupID: "protected", Revision: 1}, Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: "protected.test"}}})
	if err != nil {
		t.Fatal(err)
	}
	s := &testSession{policy: domain.OpenWrtDNSPolicy{Group: m.Group(), Gate: &domain.OpenWrtDNSGate{Upstream: netip.MustParseAddrPort("127.0.0.1:5355"), ProtectedUpstream: netip.MustParseAddrPort("127.0.0.1:5356")}}}
	s.admit = func(groups []domain.DNSGroupVersion, addresses []netip.Addr) (time.Time, error) {
		return time.Now().Add(30 * time.Second), nil
	}
	g := Gate{Begin: func(context.Context, netip.Addr) (Session, error) { return s, nil }}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("protected.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	g.Exchange = func(_ context.Context, _ netip.AddrPort, raw []byte) ([]byte, error) {
		var r dnsmessage.Message
		if r.Unpack(raw) != nil {
			return nil, ErrUnverified
		}
		r.Response, r.RecursionAvailable = true, true
		r.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: r.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 3600}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}}}}
		return r.Pack()
	}
	return s, g, raw
}

func TestProtectedAnswerWaitsForNativeReadbackAndBoundsTTL(t *testing.T) {
	s, g, raw := gateFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	s.admit = func(groups []domain.DNSGroupVersion, addresses []netip.Addr) (time.Time, error) {
		if len(groups) != 1 || len(addresses) != 1 || addresses[0].String() != "203.0.113.7" {
			t.Error("wrong admission evidence")
		}
		close(entered)
		<-release
		return time.Now().Add(8 * time.Second), nil
	}
	result := make(chan []byte, 1)
	go func() { result <- g.Answer(context.Background(), netip.MustParseAddr("192.0.2.2"), raw) }()
	<-entered
	select {
	case <-result:
		t.Fatal("answer escaped before readback")
	default:
	}
	close(release)
	var reply dnsmessage.Message
	if reply.Unpack(<-result) != nil || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 || reply.Answers[0].Header.TTL > 8 || reply.AuthenticData || !s.closed {
		t.Fatalf("bad gated reply: %+v", reply)
	}
}

func TestGateFailsClosedOnLostGenerationOrNativeFailure(t *testing.T) {
	for _, failBegin := range []bool{false, true} {
		s, g, raw := gateFixture(t)
		s.admit = func([]domain.DNSGroupVersion, []netip.Addr) (time.Time, error) { return time.Time{}, ErrUnverified }
		if failBegin {
			g.Begin = func(context.Context, netip.Addr) (Session, error) { return nil, ErrUnverified }
		}
		var reply dnsmessage.Message
		if reply.Unpack(g.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), raw)) != nil || reply.RCode != dnsmessage.RCodeServerFailure || len(reply.Answers) != 0 {
			t.Fatal("unverified answer released")
		}
	}
}

func TestAliasProtectionUsesProtectedUpstreamAndExcludesUnrelatedAddresses(t *testing.T) {
	s, g, _ := gateFixture(t)
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 15}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("ordinary.test."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}}}
	raw, _ := q.Pack()
	var endpoints []netip.AddrPort
	g.Exchange = func(_ context.Context, endpoint netip.AddrPort, _ []byte) ([]byte, error) {
		endpoints = append(endpoints, endpoint)
		r := q
		r.Response = true
		r.Answers = []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 90}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("protected.test.")}},
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("protected.test."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 90}, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}},
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("unrelated.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 90}, Body: &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}}},
		}
		return r.Pack()
	}
	s.admit = func(groups []domain.DNSGroupVersion, addresses []netip.Addr) (time.Time, error) {
		if len(groups) != 1 || len(addresses) != 1 || addresses[0].String() != "2001:db8::1" {
			t.Error("unrelated record admitted")
		}
		return time.Now().Add(time.Minute), nil
	}
	var reply dnsmessage.Message
	if reply.Unpack(g.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), raw)) != nil || reply.RCode != 0 || len(reply.Answers) != 2 || len(endpoints) != 2 || endpoints[0] != s.policy.Gate.Upstream || endpoints[1] != s.policy.Gate.ProtectedUpstream {
		t.Fatal("alias protection or answer filtering failed")
	}
}

func TestMismatchedRepliesFailClosed(t *testing.T) {
	for _, mode := range []string{"id", "question", "cycle"} {
		t.Run(mode, func(t *testing.T) {
			_, g, raw := gateFixture(t)
			original := g.Exchange
			g.Exchange = func(ctx context.Context, endpoint netip.AddrPort, raw []byte) ([]byte, error) {
				answer, _ := original(ctx, endpoint, raw)
				var r dnsmessage.Message
				r.Unpack(answer)
				switch mode {
				case "id":
					r.ID++
				case "question":
					r.Questions[0].Name = dnsmessage.MustNewName("wrong.test.")
				case "cycle":
					r.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: r.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: r.Questions[0].Name}}}
				}
				return r.Pack()
			}
			var r dnsmessage.Message
			r.Unpack(g.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), raw))
			if r.RCode != dnsmessage.RCodeServerFailure {
				t.Fatal("unsupported/mismatched reply escaped")
			}
		})
	}
}

func TestOrdinaryUnknownRecordsKeepOriginalWireMessage(t *testing.T) {
	_, g, _ := gateFixture(t)
	for _, name := range []string{"ordinary.test.", ".", "_service._tcp.ordinary.test."} {
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: 25}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: 65280, Class: dnsmessage.ClassINET}}}
		raw, _ := query.Pack()
		response := query
		response.Response = true
		response.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: 65280, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.UnknownResource{Type: 65280, Data: []byte{0xc0, 0x0c, 1, 2}}}}
		original, _ := response.Pack()
		g.Exchange = func(context.Context, netip.AddrPort, []byte) ([]byte, error) { return original, nil }
		if got := g.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), raw); string(got) != string(original) {
			t.Fatalf("ordinary DNS wire changed: %s", name)
		}
	}
}

func question(t *testing.T, name string, kind dnsmessage.Type) []byte {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}}}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestUnconfirmedStateStopsOnlyProtectedNames(t *testing.T) {
	s, g, _ := gateFixture(t)
	s.verify = func(context.Context) error { return ErrUnverified }
	s.admit = func([]domain.DNSGroupVersion, []netip.Addr) (time.Time, error) {
		t.Error("admitted without verification")
		return time.Time{}, ErrUnverified
	}
	var endpoints []netip.AddrPort
	plain := g.Exchange
	g.Exchange = func(ctx context.Context, endpoint netip.AddrPort, raw []byte) ([]byte, error) {
		endpoints = append(endpoints, endpoint)
		reply, err := plain(ctx, endpoint, raw)
		var r dnsmessage.Message
		if err != nil || r.Unpack(reply) != nil || r.Questions[0].Name.String() != "alias.test." {
			return reply, err
		}
		r.Answers = append([]dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: r.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
			Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("protected.test.")}}}, r.Answers...)
		r.Answers[1].Header.Name = dnsmessage.MustNewName("protected.test.")
		return r.Pack()
	}
	for name, want := range map[string]struct {
		code      dnsmessage.RCode
		upstreams int
	}{
		"ordinary.test.":      {dnsmessage.RCodeSuccess, 1},
		"protected.test.":     {dnsmessage.RCodeServerFailure, 0},
		"sub.protected.test.": {dnsmessage.RCodeServerFailure, 0},
		"alias.test.":         {dnsmessage.RCodeServerFailure, 1},
	} {
		endpoints = nil
		var reply dnsmessage.Message
		if err := reply.Unpack(g.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), question(t, name, dnsmessage.TypeA))); err != nil {
			t.Fatal(err)
		}
		if reply.RCode != want.code || (len(reply.Answers) != 0) != (want.code == dnsmessage.RCodeSuccess) || len(endpoints) != want.upstreams {
			t.Errorf("%s: %v, %d answers, upstreams %v", name, reply.RCode, len(reply.Answers), endpoints)
		}
		for _, endpoint := range endpoints {
			if endpoint != s.policy.Gate.Upstream {
				t.Errorf("%s: unverified query reached %s", name, endpoint)
			}
		}
	}
}

func TestProtectedServiceBindingIsEmptySuccess(t *testing.T) {
	_, g, _ := gateFixture(t)
	g.Exchange = func(context.Context, netip.AddrPort, []byte) ([]byte, error) {
		t.Error("service binding query left the gate")
		return nil, ErrUnverified
	}
	for _, kind := range []dnsmessage.Type{typeSVCB, typeHTTPS} {
		var reply dnsmessage.Message
		if err := reply.Unpack(g.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), question(t, "protected.test.", kind))); err != nil {
			t.Fatal(err)
		}
		if reply.RCode != dnsmessage.RCodeSuccess || !reply.Response || len(reply.Answers)+len(reply.Authorities)+len(reply.Additionals) != 0 {
			t.Fatalf("type %d: %+v", kind, reply)
		}
	}
}

func TestStalledProtectedQueriesLeaveRoomForOrdinaryNames(t *testing.T) {
	s, g, protected := gateFixture(t)
	entered := make(chan struct{}, 8)
	s.verify = func(ctx context.Context) error {
		entered <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	g.Begin = func(context.Context, netip.Addr) (Session, error) {
		own := *s // Sessions are never shared between queries.
		return &own, nil
	}
	limits := defaultLimits
	limits.queries = 4
	endpoint, stop := startServer(t, g, limits)
	defer stop()
	for range 2 {
		if _, err := dial(t, "udp", endpoint).Write(protected); err != nil {
			t.Fatal(err)
		}
		<-entered
	}
	if reply := exchangeOn(t, dial(t, "udp", endpoint), protected); reply.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("protected overload: %v", reply.RCode)
	}
	if reply := exchangeOn(t, dial(t, "udp", endpoint), question(t, "ordinary.test.", dnsmessage.TypeA)); reply.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("ordinary name refused: %v", reply.RCode)
	}
}
