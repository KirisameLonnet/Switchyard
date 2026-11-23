package inventory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fakeInterfaces(items ...net.Interface) func() ([]net.Interface, error) {
	return func() ([]net.Interface, error) { return items, nil }
}

func TestLocalInterfacesSortAndNoHardwareRetention(t *testing.T) {
	items := []net.Interface{{Index: 9, Name: "vlan7", MTU: 1500, Flags: net.FlagRunning, HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}}, {Index: 2, Name: "lo", MTU: 65536, Flags: net.FlagUp | net.FlagRunning}}
	got, err := observeLocalInterfaces(context.Background(), fakeInterfaces(items...))
	if err != nil {
		t.Fatal(err)
	}
	want := []LocalInterfaceObservation{{Name: "lo", IfIndex: 2, MTU: 65536, AdminUp: true, RunningFlag: true, OperationalState: "unknown"}, {Name: "vlan7", IfIndex: 9, MTU: 1500, RunningFlag: true, OperationalState: "unknown"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected observation: %#v", got)
	}
	if strings.Contains(fmt.Sprint(got), "01:02:03:04:05:06") {
		t.Fatal("hardware address retained")
	}
	items[0], items[1] = items[1], items[0]
	again, err := observeLocalInterfaces(context.Background(), fakeInterfaces(items...))
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatal("input order changed result")
	}
	empty, err := observeLocalInterfaces(context.Background(), fakeInterfaces())
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty observation: %v", err)
	}
}

func TestLocalInterfacesRejectsInvalidAndAmbiguous(t *testing.T) {
	for _, items := range [][]net.Interface{
		{{Index: 1, Name: "", MTU: 1}}, {{Index: 0, Name: "eth", MTU: 1}}, {{Index: 1, Name: "eth", MTU: 0}},
		{{Index: 1, Name: "same", MTU: 1}, {Index: 2, Name: "same", MTU: 1}}, {{Index: 1, Name: "a", MTU: 1}, {Index: 1, Name: "b", MTU: 1}},
		{{Index: 1, Name: strings.Repeat("x", 16), MTU: 1}}, {{Index: 1, Name: "\xff", MTU: 1}}, {{Index: 1, Name: "bad\nname", MTU: 1}},
		make([]net.Interface, maxLocalInterfaces+1),
	} {
		got, err := observeLocalInterfaces(context.Background(), fakeInterfaces(items...))
		if got != nil || !errors.Is(err, ErrLocalInterfacesUnknown) {
			t.Fatalf("invalid accepted: %v", err)
		}
	}
}

func TestLocalInterfacesErrorsAndCancellation(t *testing.T) {
	for _, tc := range []struct{ err, want error }{{syscall.EACCES, ErrLocalInterfacesPermission}, {syscall.EPERM, ErrLocalInterfacesPermission}, {errors.New("sensitive detail"), ErrLocalInterfacesUnknown}} {
		got, err := observeLocalInterfaces(context.Background(), func() ([]net.Interface, error) { return []net.Interface{{Index: 1, Name: "lo", MTU: 1}}, tc.err })
		if got != nil || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "sensitive") {
			t.Fatalf("error handling: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	if _, err := observeLocalInterfaces(ctx, func() ([]net.Interface, error) { called = true; return nil, nil }); !errors.Is(err, context.Canceled) || called {
		t.Fatalf("pre-cancel: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := observeLocalInterfaces(ctx, func() ([]net.Interface, error) { close(entered); <-release; return nil, nil })
		done <- err
	}()
	<-entered
	cancel()
	select {
	case <-done:
		t.Fatal("claimed to interrupt synchronous enumeration")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("post-cancel: %v", err)
	}
}

// Run only through test_local_interfaces_isolated.sh. It enters a new user and
// network namespace before the sole real call; no host-interface list is read.
func TestIsolatedRealLocalInterfaces(t *testing.T) {
	if os.Getenv("SWITCHYARD_TEST_PARENT_NETNS_FD") != "9" {
		t.Skip("requires isolated namespace test script")
	}
	parent, err := os.Readlink("/proc/self/fd/9")
	if err != nil {
		t.Fatal("missing parent namespace witness")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(parent, "net:[") || !strings.HasSuffix(parent, "]") || !strings.HasPrefix(current, "net:[") || current == parent {
		t.Fatal("isolated network namespace not verified")
	}
	got, err := ObserveLocalInterfaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "lo" || got[0].IfIndex <= 0 || got[0].MTU <= 0 || got[0].OperationalState != "unknown" {
		t.Fatal("isolated namespace did not contain only the loopback interface")
	}
}
