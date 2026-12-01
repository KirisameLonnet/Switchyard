package work

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
)

func TestBindingObservationReconciliationWire(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, message := range []proto.Message{
			&v1.ClaimRoleBindingObservationRequest{SignedReceipt: []byte("signed receipt"), ReconcileExpiredInstallation: enabled},
			&v1.RecordRoleBindingObservationRequest{SignedObservation: []byte("signed observation"), ReconcileExpiredInstallation: enabled},
		} {
			raw, err := proto.Marshal(message)
			if err != nil {
				t.Fatal(err)
			}
			decoded := message.ProtoReflect().New().Interface()
			if err := (strictCodec{}).Unmarshal(raw, decoded); err != nil || !proto.Equal(message, decoded) {
				t.Fatalf("binding observation cannot reach signature validation (reconcile=%v): %v", enabled, err)
			}
			for _, invalid := range [][]byte{
				append(bytes.Clone(raw), raw...),
				append(bytes.Clone(raw), 24, 1),
				{10, 1, 'x', 16, 2},
				{10, 1, 'x', 18, 1, 'x'},
				{10, 1, 'x', 16, 128},
				{10, 1, 'x', 16, 0, 16, 1},
			} {
				if err := (strictCodec{}).Unmarshal(invalid, decoded); err == nil {
					t.Fatalf("malformed binding observation admitted: %x", invalid)
				}
			}
		}
	}
}
