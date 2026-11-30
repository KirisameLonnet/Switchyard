package work

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
)

func TestBindingNodeRPCWireAdmission(t *testing.T) {
	for _, message := range []proto.Message{&v1.CurrentRoleBindingRequest{ResourceId: "role-binding-resource"}, &v1.RecordRoleBindingReceiptRequest{SignedReceipt: []byte("canonical-signed-envelope")}, &v1.ClaimRoleBindingObservationRequest{SignedReceipt: []byte("canonical-receipt")}, &v1.RecordRoleBindingObservationRequest{SignedObservation: []byte("canonical-observation")}} {
		raw, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		decoded := message.ProtoReflect().New().Interface()
		if err := (strictCodec{}).Unmarshal(raw, decoded); err != nil || !proto.Equal(message, decoded) {
			t.Fatalf("binding RPC not admitted: %v", err)
		}
		unknown := protowire.AppendTag(append([]byte(nil), raw...), 2, protowire.BytesType)
		unknown = protowire.AppendBytes(unknown, []byte("foreign-scope"))
		for _, bad := range [][]byte{append(append([]byte(nil), raw...), raw...), unknown, raw[:len(raw)-1], {8, 1}} {
			if err := (strictCodec{}).Unmarshal(bad, decoded); err == nil {
				t.Fatal("ambiguous binding node RPC admitted")
			}
		}
	}
	oversize, _ := proto.Marshal(&v1.RecordRoleBindingReceiptRequest{SignedReceipt: bytes.Repeat([]byte{'x'}, routedReceiptMessageLimit+9)})
	if err := (strictCodec{}).Unmarshal(oversize, &v1.RecordRoleBindingReceiptRequest{}); err == nil {
		t.Fatal("oversize binding receipt admitted")
	}
}
