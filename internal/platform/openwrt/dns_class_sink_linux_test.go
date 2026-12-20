//go:build linux

package openwrt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

// fakeIP emulates the few `ip` commands the sink uses, over in-memory state.
type fakeIP struct {
	links       map[string]string // name -> kind
	up          map[string]bool
	bridgePorts map[string][]string // bridge name -> slave ports
	ipv4Addrs   map[string][]string // name -> IPv4 addresses
	routes      map[string][]string // table -> "default dev X"
	rules       []string            // "prio fwmark table"
	log         []string
	dummyErr    error
}

func newFakeIP() *fakeIP {
	return &fakeIP{
		links:       map[string]string{},
		up:          map[string]bool{},
		bridgePorts: map[string][]string{},
		ipv4Addrs:   map[string][]string{},
		routes:      map[string][]string{},
	}
}

func (f *fakeIP) run(_ context.Context, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(line, "-j -d link show dev "):
		name := args[len(args)-1]
		kind, ok := f.links[name]
		if !ok {
			return nil, errors.New("Device does not exist")
		}
		flags := `"BROADCAST"`
		if f.up[name] {
			flags += `,"UP"`
		}
		return fmt.Appendf(nil, `[{"ifname":%q,"flags":[%s],"linkinfo":{"info_kind":%q}}]`, name, flags, kind), nil
	case strings.HasPrefix(line, "-j link show master "):
		name := args[len(args)-1]
		var out []string
		for _, p := range f.bridgePorts[name] {
			out = append(out, fmt.Sprintf(`{"ifname":%q}`, p))
		}
		return []byte("[" + strings.Join(out, ",") + "]"), nil
	case strings.HasPrefix(line, "-j -4 addr show dev "):
		name := args[len(args)-1]
		var out []string
		for _, a := range f.ipv4Addrs[name] {
			out = append(out, fmt.Sprintf(`{"family":"inet","local":%q}`, a))
		}
		return fmt.Appendf(nil, `[{"ifname":%q,"addr_info":[%s]}]`, name, strings.Join(out, ",")), nil
	case strings.HasPrefix(line, "-j -4 route show table "):
		var out []string
		for _, r := range f.routes[args[len(args)-1]] {
			parts := strings.Fields(r)
			out = append(out, fmt.Sprintf(`{"dst":%q,"dev":%q}`, parts[0], parts[2]))
		}
		return []byte("[" + strings.Join(out, ",") + "]"), nil
	case line == "-j -4 rule show":
		out := []string{`{"priority":0,"table":"local"}`, `{"priority":32766,"table":"main"}`}
		for _, r := range f.rules {
			p := strings.Fields(r)
			mark, mask, _ := strings.Cut(p[1], "/")
			out = append(out, fmt.Sprintf(`{"priority":%s,"fwmark":%q,"fwmask":%q,"table":%q}`, p[0], mark, mask, p[2]))
		}
		return []byte("[" + strings.Join(out, ",") + "]"), nil
	}
	f.log = append(f.log, line)
	switch {
	case strings.HasPrefix(line, "link add "):
		if args[4] == "dummy" && f.dummyErr != nil {
			return nil, f.dummyErr
		}
		f.links[args[2]] = args[4]
	case strings.HasPrefix(line, "link set ") && args[len(args)-1] == "up":
		f.up[args[2]] = true
	case strings.HasPrefix(line, "-4 route replace default dev "):
		f.routes[args[len(args)-1]] = []string{"default dev " + args[5]}
	case strings.HasPrefix(line, "-4 rule add priority "):
		f.rules = append(f.rules, args[4]+" "+args[6]+" "+args[8])
	case strings.HasPrefix(line, "-4 rule del priority "):
		i := slices.Index(f.rules, args[4]+" "+args[6]+" "+args[8])
		if i < 0 {
			return nil, errors.New("rule absent")
		}
		f.rules = slices.Delete(f.rules, i, i+1)
	case strings.HasPrefix(line, "-4 route flush table "):
		delete(f.routes, args[len(args)-1])
	case strings.HasPrefix(line, "link del "):
		delete(f.links, args[2])
		delete(f.up, args[2])
	default:
		return nil, errors.New("unexpected ip " + line)
	}
	return nil, nil
}

func sinkFixture(t *testing.T) (*fakeIP, domain.DNSClassSink, []domain.DNSClassMarkRoute) {
	f := newFakeIP()
	old := sinkIP
	sinkIP = f.run
	t.Cleanup(func() { sinkIP = old })
	return f, domain.DNSClassSink{Device: "swysink", Table: 200, Priority: 90},
		[]domain.DNSClassMarkRoute{{Mark: 0x40, Mask: 0xff}, {Mark: 0x41, Mask: 0xff}}
}

func TestApplyDNSClassSinkOrdersDeviceTableRulesAndIsIdempotent(t *testing.T) {
	f, sink, marks := sinkFixture(t)
	if err := ObserveDNSClassSink(t.Context(), sink, marks); !errors.Is(err, ErrDNSClassSink) {
		t.Fatalf("an absent sink must read as missing: %v", err)
	}
	if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil {
		t.Fatal(err)
	}
	want := []string{"link add swysink type dummy", "link set swysink up", "-4 route replace default dev swysink table 200",
		"-4 rule add priority 90 fwmark 0x40/0xff table 200", "-4 rule add priority 90 fwmark 0x41/0xff table 200"}
	if !slices.Equal(f.log, want) {
		t.Fatalf("the sink must be built device, table, then rules:\n%v", f.log)
	}
	f.log = nil
	if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil || len(f.log) != 0 {
		t.Fatalf("a complete sink must need no change: %v %v", err, f.log)
	}
}

func TestDNSClassSinkRebuildsAfterRestartAndRepairsDrift(t *testing.T) {
	f, sink, marks := sinkFixture(t)
	if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil {
		t.Fatal(err)
	}
	// A reboot loses everything the sink had.
	*f = *newFakeIP()
	if err := ObserveDNSClassSink(t.Context(), sink, marks); err == nil {
		t.Fatal("a lost sink must not read as installed")
	}
	if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	// Each single deletion is detected by the read-back.
	for name, drift := range map[string]func(){
		"rule deleted":   func() { f.rules = f.rules[1:] },
		"route replaced": func() { f.routes["200"] = []string{"default dev eth1"} },
		"device down":    func() { f.up["swysink"] = false },
		"device gone":    func() { delete(f.links, "swysink") },
		"extra route":    func() { f.routes["200"] = append(f.routes["200"], "default dev eth1") },
	} {
		if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil {
			t.Fatal(err)
		}
		drift()
		if err := ObserveDNSClassSink(t.Context(), sink, marks); err == nil {
			t.Fatalf("%s not detected", name)
		}
		*f = *newFakeIP()
	}
}

func TestApplyDNSClassSinkRefusesForeignState(t *testing.T) {
	for name, setup := range map[string]func(*fakeIP){
		"device is not a dummy":      func(f *fakeIP) { f.links["swysink"] = "veth" },
		"table holds another route":  func(f *fakeIP) { f.routes["200"] = []string{"default dev eth1"} },
		"priority held by other tbl": func(f *fakeIP) { f.rules = []string{"90 0x7/0xff 300"} },
	} {
		f, sink, marks := sinkFixture(t)
		setup(f)
		if err := ApplyDNSClassSink(t.Context(), sink, marks); !errors.Is(err, ErrDNSClassSink) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// An earlier version of the sink (other marks, same table) is replaced.
	f, sink, marks := sinkFixture(t)
	f.rules = []string{"90 0x7/0xff 200"}
	if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil || slices.Contains(f.rules, "90 0x7/0xff 200") {
		t.Fatalf("stale own rule kept: %v %v", err, f.rules)
	}
}

func TestRemoveDNSClassSinkLeavesNothingAndKeepsForeignDevices(t *testing.T) {
	f, sink, marks := sinkFixture(t)
	if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil {
		t.Fatal(err)
	}
	f.rules = append(f.rules, strconv.Itoa(100)+" 0x1/0xff 101") // an egress rule must survive
	if err := RemoveDNSClassSink(t.Context(), sink, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.links) != 0 || len(f.routes) != 0 || !slices.Equal(f.rules, []string{"100 0x1/0xff 101"}) {
		t.Fatalf("residue: links=%v routes=%v rules=%v", f.links, f.routes, f.rules)
	}
	if err := RemoveDNSClassSink(t.Context(), sink, nil); err != nil {
		t.Fatalf("removal must be repeatable: %v", err)
	}
	f.links["swysink"] = "veth"
	if err := RemoveDNSClassSink(t.Context(), sink, nil); err != nil || f.links["swysink"] != "veth" {
		t.Fatalf("a non-dummy device must never be deleted: %v", err)
	}
}

func TestApplyDNSClassSinkFallsBackToEmptyBridgeWithoutDummy(t *testing.T) {
	for _, errMsg := range []string{
		"Error: Unknown device type.",
		"RTNETLINK answers: Operation not supported",
		"not supported",
	} {
		t.Run(errMsg, func(t *testing.T) {
			f, sink, marks := sinkFixture(t)
			f.dummyErr = errors.New(errMsg)

			if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil {
				t.Fatalf("apply with bridge fallback: %v", err)
			}
			want := []string{
				"link add swysink type dummy",
				"link add swysink type bridge stp_state 0",
				"link set swysink up",
				"-4 route replace default dev swysink table 200",
				"-4 rule add priority 90 fwmark 0x40/0xff table 200",
				"-4 rule add priority 90 fwmark 0x41/0xff table 200",
			}
			if !slices.Equal(f.log, want) {
				t.Fatalf("unexpected fallback sequence:\ngot:  %v\nwant: %v", f.log, want)
			}
			if f.links["swysink"] != "bridge" {
				t.Fatalf("expected bridge kind, got %q", f.links["swysink"])
			}
			// Idempotent re-apply and observe.
			f.log = nil
			if err := ObserveDNSClassSink(t.Context(), sink, marks); err != nil {
				t.Fatalf("observe empty bridge sink: %v", err)
			}
			if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil || len(f.log) != 0 {
				t.Fatalf("complete bridge sink must need no change: %v %v", err, f.log)
			}
			// Clean removal deletes the empty unaddressed bridge.
			if err := RemoveDNSClassSink(t.Context(), sink, nil); err != nil {
				t.Fatalf("remove empty bridge sink: %v", err)
			}
			if len(f.links) != 0 || len(f.routes) != 0 || len(f.rules) != 0 {
				t.Fatalf("residue after removal: links=%v routes=%v rules=%v", f.links, f.routes, f.rules)
			}
		})
	}
}

func TestDNSClassSinkRefusesForeignBridge(t *testing.T) {
	for name, setup := range map[string]func(*fakeIP){
		"bridge with slave port": func(f *fakeIP) {
			f.links["swysink"] = "bridge"
			f.up["swysink"] = true
			f.bridgePorts["swysink"] = []string{"eth0"}
		},
		"bridge with IPv4 address": func(f *fakeIP) {
			f.links["swysink"] = "bridge"
			f.up["swysink"] = true
			f.ipv4Addrs["swysink"] = []string{"192.168.1.1"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, sink, marks := sinkFixture(t)
			setup(f)
			if err := ObserveDNSClassSink(t.Context(), sink, marks); !errors.Is(err, ErrDNSClassSink) {
				t.Fatalf("observe must refuse %s: %v", name, err)
			}
			if err := ApplyDNSClassSink(t.Context(), sink, marks); !errors.Is(err, ErrDNSClassSink) {
				t.Fatalf("apply must refuse %s: %v", name, err)
			}
			if err := RemoveDNSClassSink(t.Context(), sink, nil); err != nil || f.links["swysink"] != "bridge" {
				t.Fatalf("remove must never delete %s: %v links=%v", name, err, f.links)
			}
		})
	}
}

func TestActivationInstallsSinkBeforeClassChainAndWithdrawsInOrder(t *testing.T) {
	sink := domain.DNSClassSink{Device: "swysink", Table: 200, Priority: 90}
	other := domain.DNSClassSink{Device: "swysink", Table: 201, Priority: 90}
	marks := []domain.DNSClassMarkRoute{{Mark: 0x40, Mask: 0xff}}
	var events []string
	applyOld, removeOld := applyDNSClassSink, removeDNSClassSink
	t.Cleanup(func() { applyDNSClassSink, removeDNSClassSink = applyOld, removeOld })
	applyDNSClassSink = func(_ context.Context, s domain.DNSClassSink, _ []domain.DNSClassMarkRoute) error {
		events = append(events, fmt.Sprintf("apply:%d", s.Table))
		return nil
	}
	removeDNSClassSink = func(_ context.Context, s domain.DNSClassSink, _ []domain.DNSClassMarkRoute) error {
		events = append(events, fmt.Sprintf("remove:%d", s.Table))
		return nil
	}
	activate := func(err error) func() error {
		return func() error { events = append(events, "class-chain"); return err }
	}
	run := func(next, previous *domain.DNSClassSink, activateErr error) error {
		events = nil
		return activateWithDNSClassSink(t.Context(), next, marks, previous, activate(activateErr))
	}

	if err := run(&sink, nil, nil); err != nil || !slices.Equal(events, []string{"apply:200", "class-chain"}) {
		t.Fatalf("sink must precede the class chain: %v %v", err, events)
	}
	boom := errors.New("fw4 reload failed")
	if err := run(&sink, nil, boom); !errors.Is(err, boom) || !slices.Equal(events, []string{"apply:200", "class-chain", "remove:200"}) {
		t.Fatalf("a failed activation must withdraw the new sink: %v %v", err, events)
	}
	if err := run(&sink, &sink, boom); !errors.Is(err, boom) || slices.Contains(events, "remove:200") {
		t.Fatalf("a sink owned by the previous installation must stay: %v", events)
	}
	if err := run(&sink, &other, nil); err != nil || !slices.Equal(events, []string{"apply:200", "class-chain", "remove:201"}) {
		t.Fatalf("the previous sink goes only after the new chain is active: %v", events)
	}
	if err := run(nil, &sink, nil); err != nil || !slices.Equal(events, []string{"class-chain", "remove:200"}) {
		t.Fatalf("removal must drop the class chain before the sink: %v", events)
	}
	applyDNSClassSink = func(context.Context, domain.DNSClassSink, []domain.DNSClassMarkRoute) error { return ErrDNSClassSink }
	events = nil
	if err := activateWithDNSClassSink(t.Context(), &sink, marks, nil, activate(nil)); !errors.Is(err, ErrDNSClassSink) || len(events) != 0 {
		t.Fatalf("no class chain may be activated without its sink: %v %v", err, events)
	}
}
