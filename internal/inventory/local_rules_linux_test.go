package inventory

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestLocalRuleDumpCompletionAndBounds(t *testing.T) {
	body := ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, ruleAttr(unix.FRA_PRIORITY, 99))
	msg := packet(t, unix.RTM_NEWRULE, netlink.Multi, 1, 42, body)
	done := packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 42, []byte{0, 0, 0, 0})
	d := &localRuleDump{sequence: 1, pid: 42}
	complete, err := d.addDatagram(append(append([]byte(nil), msg...), done...))
	if err != nil || !complete || len(d.bodies) != 1 {
		t.Fatal("clean dump rejected")
	}
	got, err := DecodeLinuxRuleMessages(localRuleOrder(), d.bodies)
	if err != nil || len(got) != 1 || got[0].Priority == nil || *got[0].Priority != 99 {
		t.Fatal("dump body unavailable")
	}
	if _, err = d.addDatagram(done); err == nil {
		t.Fatal("data after done accepted")
	}
	for _, bad := range [][]byte{
		packet(t, unix.NLMSG_DONE, netlink.Multi|netlink.DumpInterrupted, 1, 42, nil),
		packet(t, unix.NLMSG_DONE, netlink.Multi|netlink.DumpFiltered, 1, 42, nil),
		packet(t, unix.NLMSG_DONE, 0, 1, 42, nil), packet(t, unix.NLMSG_DONE, netlink.Multi, 2, 42, nil), packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 43, nil),
		packet(t, unix.RTM_NEWRULE, 0, 1, 42, body), packet(t, unix.RTM_NEWROUTE, netlink.Multi, 1, 42, body),
		append(append([]byte(nil), msg...), 0), make([]byte, maxRouteDatagram+1),
		append(append([]byte(nil), done...), msg...),
	} {
		state := &localRuleDump{sequence: 1, pid: 42}
		if _, err := state.addDatagram(bad); err == nil {
			t.Fatal("invalid dump accepted")
		}
	}
	state := &localRuleDump{sequence: 1, pid: 42, total: maxLinuxRuleSnapshotBytes}
	if _, err = state.addDatagram(msg); err == nil {
		t.Fatal("total bound ignored")
	}
	state = &localRuleDump{sequence: 1, pid: 42, count: maxLinuxRuleMessages + 1}
	if _, err = state.addDatagram(done); err == nil {
		t.Fatal("count bound ignored")
	}
	errno := make([]byte, 4)
	negative := -int32(syscall.EACCES)
	binary.NativeEndian.PutUint32(errno, uint32(negative))
	state = &localRuleDump{sequence: 1, pid: 42}
	if _, err = state.addDatagram(packet(t, unix.NLMSG_ERROR, 0, 1, 42, errno)); !errors.Is(err, ErrLocalRulesPermission) {
		t.Fatalf("permission classification: %v", err)
	}
	state = &localRuleDump{sequence: 1, pid: 42}
	if _, err = state.addDatagram(packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 42, errno)); !errors.Is(err, ErrLocalRulesPermission) {
		t.Fatalf("terminal error: %v", err)
	}
	if !errors.Is(localRuleErr(syscall.EPERM), ErrLocalRulesPermission) || !errors.Is(localRuleErr(errors.New("private")), ErrLocalRulesUnknown) {
		t.Fatal("unexpected error classification")
	}
}
func TestLocalRuleDatagramSenderAndTruncation(t *testing.T) {
	done := packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 42, nil)
	for _, tc := range []struct {
		flags  int
		source unix.Sockaddr
	}{
		{unix.MSG_TRUNC, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}}, {unix.MSG_CTRUNC, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}},
		{0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: 1}}, {0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}}, {0, &unix.SockaddrNetlink{Family: unix.AF_UNIX}}, {0, nil},
	} {
		state := &localRuleDump{sequence: 1, pid: 42}
		if _, err := consumeLocalRuleDatagram(state, done, tc.flags, tc.source); err == nil || state.done {
			t.Fatal("unsafe sender or truncation accepted")
		}
	}
	state := &localRuleDump{sequence: 1, pid: 42}
	if done, err := consumeLocalRuleDatagram(state, done, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil || !done {
		t.Fatal("kernel terminal rejected")
	}
}

func TestLocalRuleDumpPreservesOrderAndRejectsPartialFailure(t *testing.T) {
	first := ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, ruleAttr(unix.FRA_PRIORITY, 7))
	second := ruleBody(t, unix.AF_INET6, unix.FR_ACT_PROHIBIT, 0, ruleAttr(unix.FRA_PRIORITY, 7))
	state := &localRuleDump{sequence: 1, pid: 42}
	for _, data := range [][]byte{first, second} {
		if done, err := state.addDatagram(packet(t, unix.RTM_NEWRULE, netlink.Multi, 1, 42, data)); err != nil || done {
			t.Fatal("invalid intermediate state")
		}
	}
	if done, err := state.addDatagram(packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 42, nil)); err != nil || !done {
		t.Fatal("terminal rejected")
	}
	rules, err := DecodeLinuxRuleMessages(localRuleOrder(), state.bodies)
	if err != nil || len(rules) != 2 || rules[0].Family != "ipv4" || rules[1].Family != "ipv6" || rules[0].Priority == nil || rules[1].Priority == nil || *rules[0].Priority != 7 || *rules[1].Priority != 7 {
		t.Fatal("order or duplicate priority lost")
	}
	state = &localRuleDump{sequence: 1, pid: 42}
	if _, err := state.addDatagram(packet(t, unix.RTM_NEWRULE, netlink.Multi, 1, 42, first)); err != nil {
		t.Fatal(err)
	}
	if done, err := state.addDatagram(packet(t, unix.NLMSG_DONE, netlink.Multi|netlink.DumpInterrupted, 1, 42, nil)); err == nil || done {
		t.Fatal("interrupted partial dump accepted")
	}
	state = &localRuleDump{sequence: 1, pid: 42, count: maxLinuxRuleMessages}
	if done, err := state.addDatagram(packet(t, unix.NLMSG_DONE, netlink.Multi, 1, 42, nil)); err != nil || !done {
		t.Fatal("terminal after maximum rule count rejected")
	}
}
func TestLocalRulesCancelledBeforeQuery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := ObserveLocalRules(ctx)
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, LocalRules{}) {
		t.Fatal("cancelled query succeeded")
	}
	got, err = ObserveLocalRules(nil)
	if !errors.Is(err, ErrLocalRulesUnknown) || !reflect.DeepEqual(got, LocalRules{}) {
		t.Fatal("nil context succeeded")
	}
}

func TestLocalRulesDeadlineAfterDecoding(t *testing.T) {
	deadline := time.Unix(100, 0)
	body := ruleBody(t, unix.AF_INET, unix.FR_ACT_TO_TBL, 100, ruleAttr(unix.FRA_PRIORITY, 99))
	before := deadline.Add(-time.Nanosecond)
	if err := localRuleDeadline(context.Background(), deadline, before); err != nil {
		t.Fatal("unexpired deadline rejected")
	}
	for _, now := range []time.Time{deadline, deadline.Add(time.Nanosecond)} {
		if !errors.Is(localRuleDeadline(context.Background(), deadline, now), ErrLocalRulesUnknown) {
			t.Fatal("deadline not enforced")
		}
	}
	calls := 0
	clock := func() time.Time {
		calls++
		if calls == 1 {
			return before
		}
		return deadline
	}
	got, err := finishLocalRules(context.Background(), [][]byte{body}, deadline, clock)
	if !errors.Is(err, ErrLocalRulesUnknown) || !reflect.DeepEqual(got, LocalRules{}) || calls != 2 {
		t.Fatal("decode finishing at deadline returned data")
	}
	got, err = finishLocalRules(context.Background(), [][]byte{body}, deadline, func() time.Time { return before })
	if err != nil || len(got.Rules) != 1 || got.Complete {
		t.Fatal("unexpired complete decoding rejected")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err = finishLocalRules(ctx, [][]byte{body}, deadline, func() time.Time { return before })
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, LocalRules{}) {
		t.Fatal("cancelled decoding returned data")
	}
}

// This helper only runs after the script creates a new user/network namespace
// and passes an open witness to the parent's network namespace. It does not
// inspect the host or print rule content.
func TestIsolatedRealLocalRules(t *testing.T) {
	if os.Getenv("SWITCHYARD_TEST_PARENT_NETNS_FD") != "9" {
		t.Skip("requires isolated namespace test script")
	}
	parent, err := os.Readlink("/proc/self/fd/9")
	if err != nil {
		t.Fatal("missing namespace witness")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(parent, "net:[") || !strings.HasSuffix(parent, "]") || !strings.HasPrefix(current, "net:[") || parent == current {
		t.Fatal("network namespace isolation not verified")
	}
	got, err := ObserveLocalRules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Complete {
		t.Fatal("non-atomic dump claimed completeness")
	}
	found4, found6 := false, false
	for _, r := range got.Rules {
		if r.Priority == nil || r.Unsupported || r.MarkValue == nil || r.MarkMask == nil || *r.MarkValue != 0x10 || *r.MarkMask != 0xf0 {
			continue
		}
		if r.Family == "ipv4" && *r.Priority == 11001 && r.Action == "lookup" && r.Table != nil && *r.Table == 100 {
			found4 = true
		}
		if r.Family == "ipv6" && *r.Priority == 11002 && r.Action == "prohibit" && r.Table == nil {
			found6 = true
		}
	}
	if !found4 || !found6 {
		t.Fatal("isolated expected rules missing or unsupported")
	}
}
