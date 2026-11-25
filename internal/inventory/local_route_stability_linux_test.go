package inventory

import (
	"errors"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"testing"
)

func TestIsolatedRouteChangesInvalidateStableRead(t *testing.T) {
	parent := os.Getenv("SWITCHYARD_STABILITY_PARENT_NS")
	if parent == "" {
		t.Skip("requires isolated routing test namespace")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	current, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil || os.Geteuid() != 0 || current == parent {
		t.Fatal("test is outside its private routing namespace")
	}
	var before, after LocalRoutes
	err = ObserveStableLocalRouting(t.Context(), func() error {
		var err error
		before, err = ObserveLocalRoutes(t.Context())
		return err
	})
	if err != nil {
		t.Fatalf("quiet native routing rejected: %v", err)
	}
	err = ObserveStableLocalRouting(t.Context(), func() error {
		for _, command := range []string{"add", "del"} {
			out, err := exec.CommandContext(t.Context(), "ip", "-4", "route", command, "blackhole",
				"203.0.113.91/32", "table", "101").CombinedOutput()
			if err != nil {
				t.Fatalf("could not change routing inside the private observation: %v %s", err, out)
			}
		}
		var err error
		after, err = ObserveLocalRoutes(t.Context())
		return err
	})
	if !errors.Is(err, ErrLocalRoutingChanged) || !reflect.DeepEqual(before, after) {
		t.Fatalf("the monitor did not catch a restored route table: %v, same dump %t", err, reflect.DeepEqual(before, after))
	}
	t.Log("native rtnetlink detected a route added and removed between identical FIB dumps")
}
