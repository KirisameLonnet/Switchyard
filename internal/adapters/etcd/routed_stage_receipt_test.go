package etcd

import (
	"errors"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func TestRouteStageReceiptRepinsAfterObservationRefresh(t *testing.T) {
	for _, tc := range []struct {
		name     string
		withdraw bool
	}{
		{"a fresh readback retains the same prerequisite", false},
		{"withdrawn readiness cannot authorize the receipt", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := sandboxEtcd(t)
			store := Store{client: client}
			ctx := t.Context()
			const observation = "/route-stage/downstream-observation"
			const receipt = "/route-stage/ingress-receipt"
			const ready = "/route-stage/ingress-ready"
			if _, err := client.Put(ctx, observation, "first verified observation"); err != nil {
				t.Fatal(err)
			}
			attempts := 0
			err := store.writeRouteStageReceipt(ctx, domain.RouteStageReceipt{}, func() ([]clientv3.Cmp, []clientv3.Op, error) {
				attempts++
				view, err := client.Get(ctx, observation)
				if err != nil {
					return nil, nil, err
				}
				if len(view.Kvs) != 1 {
					return nil, nil, ErrRoutedDependency
				}
				compare := recordCondition(observation, view.Kvs[0])
				if attempts == 1 {
					// Update the prerequisite after admission read its revision,
					// but before the atomic receipt and readiness write.
					if tc.withdraw {
						_, err = client.Delete(ctx, observation)
					} else {
						_, err = client.Put(ctx, observation, "new verified observation for the same receipt")
					}
					if err != nil {
						return nil, nil, err
					}
				}
				return []clientv3.Cmp{compare}, []clientv3.Op{clientv3.OpPut(receipt, "signed ingress receipt"), clientv3.OpPut(ready, "signed ingress receipt")}, nil
			})
			if attempts != 2 || tc.withdraw && !errors.Is(err, ErrRoutedDependency) || !tc.withdraw && err != nil {
				t.Fatalf("receipt did not repin the original prerequisite safely: %d attempts, %v", attempts, err)
			}
			rows, err := client.Txn(ctx).Then(clientv3.OpGet(receipt), clientv3.OpGet(ready)).Commit()
			if err != nil {
				t.Fatal(err)
			}
			written, err := transactionReads(rows.Responses, 2)
			if err != nil || tc.withdraw && (written[0] != nil || written[1] != nil) ||
				!tc.withdraw && (written[0] == nil || !sameDurableAssignment(written[0], written[1])) {
				t.Fatalf("receipt and readiness were not written atomically: %v", err)
			}
		})
	}
}
