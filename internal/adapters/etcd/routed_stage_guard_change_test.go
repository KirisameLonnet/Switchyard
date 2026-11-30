package etcd

import (
	"reflect"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
)

func TestGuardComparisonsPreserveContradictorySnapshots(t *testing.T) {
	a := clientv3.Compare(clientv3.ModRevision("shared"), "=", int64(8))
	b := clientv3.Compare(clientv3.ModRevision("shared"), "=", int64(9))
	c := clientv3.Compare(clientv3.LeaseValue("shared"), "=", int64(0))
	result, err := compactGuardComparisons([]clientv3.Cmp{a, c, a, b, c})
	if err != nil || len(result) != 3 {
		t.Fatalf("snapshot predicates were broadened or duplicates retained: %v %#v", err, result)
	}
	for i, expect := range []clientv3.Cmp{a, c, b} {
		if !reflect.DeepEqual(result[i], expect) {
			t.Fatal("comparison semantics or contradictory revision changed")
		}
	}
}
