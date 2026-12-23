package dnsgate

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"switchyard/internal/domain"
)

type rejections struct {
	mu   sync.Mutex
	seen []Reason
}

func (r *rejections) record(_ context.Context, reason Reason, _ error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, reason)
}

func (r *rejections) has(reason Reason) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.seen, reason)
}

func startServer(t *testing.T, gate Gate, limits serveLimits) (netip.AddrPort, func()) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := netip.MustParseAddrPort(tcp.Addr().String())
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- serveWith(ctx, udp, tcp, gate, limits) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				t.Error("server did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return endpoint, stop
}

func dial(t *testing.T, network string, endpoint netip.AddrPort) net.Conn {
	t.Helper()
	conn, err := net.Dial(network, endpoint.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	return conn
}

func exchangeOn(t *testing.T, conn net.Conn, request []byte) dnsmessage.Message {
	t.Helper()
	var raw []byte
	var err error
	if conn.RemoteAddr().Network() == "tcp" {
		if err = writeFrame(conn, request); err == nil {
			raw, err = readFrame(conn)
		}
	} else if _, err = conn.Write(request); err == nil {
		buf := make([]byte, 65535)
		var n int
		n, err = conn.Read(buf)
		raw = buf[:n]
	}
	var reply dnsmessage.Message
	if err != nil || reply.Unpack(raw) != nil {
		t.Fatalf("exchange: %v", err)
	}
	return reply
}

func TestServeIdleTCPConnectionsDoNotConsumeQueryCapacity(t *testing.T) {
	_, gate, request := gateFixture(t)
	endpoint, stop := startServer(t, gate, defaultLimits)
	for i := 0; i < 100; i++ {
		dial(t, "tcp", endpoint)
	}
	// Accept is FIFO: an answered query here means the idle ones are held.
	last := dial(t, "tcp", endpoint)
	for i := 0; i < 2; i++ { // The connection stays reusable.
		if reply := exchangeOn(t, last, request); reply.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("TCP refused: %v", reply.RCode)
		}
	}
	if reply := exchangeOn(t, dial(t, "udp", endpoint), request); reply.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("UDP refused beside idle TCP: %v", reply.RCode)
	}
	stop()
}

func TestServeOverloadFailsClosedAndCancelLeavesNoGoroutines(t *testing.T) {
	_, gate, request := gateFixture(t)
	before := runtime.NumGoroutine()
	entered := make(chan struct{}, 8)
	gate.Begin = func(ctx context.Context, _ netip.Addr) (Session, error) {
		entered <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	var rejected rejections
	gate.OnReject = rejected.record
	limits := defaultLimits
	limits.queries = 2
	endpoint, stop := startServer(t, gate, limits)
	idle := dial(t, "tcp", endpoint)
	for i := 0; i < limits.queries; i++ {
		if _, err := dial(t, "udp", endpoint).Write(request); err != nil {
			t.Fatal(err)
		}
		<-entered
	}
	for _, network := range []string{"udp", "tcp"} {
		reply := exchangeOn(t, dial(t, network, endpoint), request)
		if reply.RCode != dnsmessage.RCodeServerFailure || len(reply.Answers) != 0 || len(reply.Questions) != 1 || reply.ID != 42 {
			t.Fatalf("%s overload did not fail closed: %+v", network, reply)
		}
	}
	if !rejected.has(ReasonOverload) || len(entered) != 0 {
		t.Fatal("overload not reported or gate bypassed")
	}
	stop()
	if _, err := idle.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle connection survived cancellation")
	}
	for deadline := time.Now().Add(2 * time.Second); runtime.NumGoroutine() > before; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines leaked: %d > %d", runtime.NumGoroutine(), before)
		}
	}
}

func TestServeBoundsAndExpiresTCPConnections(t *testing.T) {
	_, gate, request := gateFixture(t)
	var rejected rejections
	gate.OnReject = rejected.record
	limits := defaultLimits
	limits.connections, limits.idle = 1, 200*time.Millisecond
	endpoint, _ := startServer(t, gate, limits)
	first := dial(t, "tcp", endpoint)
	exchangeOn(t, first, request)
	if _, err := dial(t, "tcp", endpoint).Read(make([]byte, 1)); err == nil || !rejected.has(ReasonTCPLimit) {
		t.Fatal("connection limit not enforced")
	}
	if _, err := first.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle connection did not expire")
	}
}

// negativeWithDottedSOA builds an NXDOMAIN whose SOA mailbox has the label
// "zhangxi.zhang", which dnsmessage cannot unpack.
func negativeWithDottedSOA(t *testing.T, query []byte) []byte {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		t.Fatal(err)
	}
	message.Response, message.RCode = true, dnsmessage.RCodeNameError
	message.Additionals = nil
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	wire[9] = 1                              // one authority record
	data := []byte{0xc0, 0x0c, 13}           // MNAME
	data = append(data, "zhangxi.zhang"...)  // RNAME
	data = append(data, 0xc0, 0x0c)          // RNAME suffix
	data = append(data, make([]byte, 20)...) // counters
	wire = append(wire, 0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 60, 0, byte(len(data)))
	wire = append(wire, data...)
	if (&dnsmessage.Message{}).Unpack(wire) == nil {
		t.Fatal("fixture no longer exercises the unpack limit")
	}
	return wire
}

func TestGateNegativeAnswerWithDottedSOALabel(t *testing.T) {
	for _, name := range []string{"ordinary.test.", "protected.test."} {
		_, gate, _ := gateFixture(t)
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		raw, _ := query.Pack()
		original := negativeWithDottedSOA(t, raw)
		gate.Exchange = func(context.Context, netip.AddrPort, []byte) ([]byte, error) { return original, nil }
		got := gate.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), raw)
		var reply dnsmessage.Message
		if name == "ordinary.test." {
			if string(got) != string(original) {
				t.Fatal("ordinary negative answer changed")
			}
		} else if reply.Unpack(got) != nil || reply.RCode != dnsmessage.RCodeNameError || len(reply.Answers)+len(reply.Authorities) != 0 {
			t.Fatalf("protected negative answer: %+v", reply)
		}
	}
}

func TestExchangeAcceptsDottedSOALabel(t *testing.T) {
	_, _, request := gateFixture(t)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	wire := negativeWithDottedSOA(t, request)
	go func() {
		buf := make([]byte, 4096)
		if _, peer, err := udp.ReadFromUDP(buf); err == nil {
			udp.WriteToUDP(wire, peer)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := Exchange(ctx, netip.MustParseAddrPort(udp.LocalAddr().String()), request)
	if err != nil || string(got) != string(wire) {
		t.Fatalf("exchange: %v", err)
	}
}

func TestGateRejectsDottedAnswerNameAndBrokenStructure(t *testing.T) {
	_, gate, raw := gateFixture(t)
	good, _ := gate.Exchange(context.Background(), netip.AddrPort{}, raw)
	dotted := append([]byte(nil), good...)
	dotted[7] = 2
	dotted = append(dotted, 3, 'a', '.', 'b', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
	truncatedData := append([]byte(nil), good...)
	truncatedData[9] = 1
	truncatedData = append(truncatedData, 0, 0, 6, 0, 1, 0, 0, 0, 60, 0, 9, 1)
	missingRecord := append([]byte(nil), good...)
	missingRecord[11] = 1
	pointerLoop := append([]byte(nil), good...)
	pointerLoop[9] = 1
	pointerLoop = append(pointerLoop, 0xc0, byte(len(good)), 0, 6, 0, 1, 0, 0, 0, 60, 0, 0)
	for name, wire := range map[string][]byte{"dotted": dotted, "rdlength": truncatedData, "count": missingRecord, "pointer": pointerLoop} {
		var rejected rejections
		gate.OnReject = rejected.record
		gate.Exchange = func(context.Context, netip.AddrPort, []byte) ([]byte, error) { return wire, nil }
		servfail(t, gate.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), raw))
		if !rejected.has(ReasonResponseInvalid) {
			t.Fatalf("%s: %v", name, rejected.seen)
		}
	}
}

func TestGateReportsRefusalReasons(t *testing.T) {
	for want, setup := range map[Reason]func(*testSession, *Gate, *[]byte){
		ReasonBegin: func(_ *testSession, g *Gate, _ *[]byte) {
			g.Begin = func(context.Context, netip.Addr) (Session, error) { return nil, ErrUnverified }
		},
		ReasonBeginSource: func(_ *testSession, g *Gate, _ *[]byte) {
			g.Begin = func(context.Context, netip.Addr) (Session, error) {
				return nil, &Rejection{Reason: ReasonBeginSource, Err: ErrUnverified}
			}
		},
		ReasonAdmit: func(s *testSession, _ *Gate, _ *[]byte) {
			s.admit = func([]domain.DNSGroupVersion, []netip.Addr) (time.Time, error) { return time.Time{}, ErrUnverified }
		},
		ReasonVerify: func(s *testSession, _ *Gate, _ *[]byte) {
			s.verify = func(context.Context) error { return ErrUnverified }
		},
		ReasonVerifyPhase: func(s *testSession, _ *Gate, _ *[]byte) {
			s.verify = func(context.Context) error { return &Rejection{Reason: ReasonVerifyPhase, Err: ErrUnverified} }
		},
		ReasonProtectedType: func(_ *testSession, _ *Gate, raw *[]byte) {
			var q dnsmessage.Message
			q.Unpack(*raw)
			q.Questions[0].Type = dnsmessage.TypeTXT
			*raw, _ = q.Pack()
		},
	} {
		s, gate, raw := gateFixture(t)
		var rejected rejections
		gate.OnReject = rejected.record
		setup(s, &gate, &raw)
		servfail(t, gate.Answer(context.Background(), netip.MustParseAddr("127.0.0.1"), raw))
		if !slices.Equal(rejected.seen, []Reason{want}) {
			t.Fatalf("want %s: %v", want, rejected.seen)
		}
	}
}

func TestServeUDPSizeFollowsEDNS(t *testing.T) {
	for _, test := range []struct {
		advertised, records int
		truncated           bool
	}{
		{0, 25, false}, {0, 35, true}, // no EDNS: 512
		{100, 25, false}, {100, 35, true}, // below the floor
		{900, 35, false}, {900, 60, true},
		{4096, 70, false}, {4096, 90, true}, // capped at 1232
	} {
		_, gate, request := gateFixture(t)
		var query dnsmessage.Message
		query.Unpack(request)
		if test.advertised != 0 {
			var header dnsmessage.ResourceHeader
			header.SetEDNS0(test.advertised, dnsmessage.RCodeSuccess, true)
			query.Additionals = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.OPTResource{}}}
		}
		raw, _ := query.Pack()
		gate.Exchange = func(context.Context, netip.AddrPort, []byte) ([]byte, error) {
			reply := query
			reply.Response, reply.Additionals = true, nil
			for i := range test.records {
				reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, byte(i)}}})
			}
			return reply.Pack()
		}
		endpoint, stop := startServer(t, gate, defaultLimits)
		reply := exchangeOn(t, dial(t, "udp", endpoint), raw)
		stop()
		if reply.Truncated != test.truncated || !test.truncated && len(reply.Answers) != test.records {
			t.Fatalf("%+v: truncated=%v answers=%d", test, reply.Truncated, len(reply.Answers))
		}
		if opt, ok := requestOPT(reply); ok != (test.advertised != 0) || ok && !opt.DNSSECAllowed() {
			t.Fatalf("%+v: OPT in reply %v", test, ok)
		}
	}
}

func TestLogLimiterCountsSuppressedEventsPerReason(t *testing.T) {
	limiter := NewLogLimiter(10 * time.Second)
	now := time.Unix(100, 0)
	limiter.now = func() time.Time { return now }
	check := func(reason Reason, total uint64, log bool) {
		t.Helper()
		if n, ok := limiter.Observe(reason); n != total || ok != log {
			t.Fatalf("%s: %d %v", reason, n, ok)
		}
	}
	check(ReasonOverload, 1, true)
	check(ReasonOverload, 2, false)
	check(ReasonAdmit, 1, true)
	now = now.Add(10 * time.Second)
	check(ReasonOverload, 3, true)
}
