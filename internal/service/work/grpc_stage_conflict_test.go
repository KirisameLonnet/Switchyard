package work

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
)

func TestStageConflictWireAdmission(t *testing.T) {
	message := &v1.RecordRouteStageConflictRequest{SignedConflict: []byte(`{"signed":"envelope"}`)}
	raw, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	var decoded v1.RecordRouteStageConflictRequest
	if err := (strictCodec{}).Unmarshal(raw, &decoded); err != nil || !proto.Equal(message, &decoded) {
		t.Fatalf("the registered conflict RPC cannot reach signature validation: %v", err)
	}
	unknown := protowire.AppendTag(append([]byte(nil), raw...), 2, protowire.BytesType)
	unknown = protowire.AppendBytes(unknown, []byte("foreign-field"))
	oversize, err := proto.Marshal(&v1.RecordRouteStageConflictRequest{SignedConflict: bytes.Repeat([]byte{'x'}, routeStageSampleLimit+9)})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"duplicate":  append(append([]byte(nil), raw...), raw...),
		"unknown":    unknown,
		"truncated":  raw[:len(raw)-1],
		"oversize":   oversize,
		"wrong type": {8, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var rejected v1.RecordRouteStageConflictRequest
			if err := (strictCodec{}).Unmarshal(data, &rejected); err == nil {
				t.Fatal("malformed conflict request passed strict wire admission")
			}
		})
	}
}

func TestGuardChangeRPCWireAdmission(t *testing.T) {
	for _, message := range []proto.Message{
		&v1.PrepareRouteStageGuardChangeRequest{SignedReceipt: []byte("receipt"), Action: "protect"},
		&v1.ClaimRouteStageGuardChangeRequest{SignedReceipt: []byte("receipt"), Change: []byte("permit")},
	} {
		raw, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		decoded := message.ProtoReflect().New().Interface()
		if err := (strictCodec{}).Unmarshal(raw, decoded); err != nil || !proto.Equal(decoded, message) {
			t.Fatalf("guard change RPC failed wire admission: %v", err)
		}
		if err := (strictCodec{}).Unmarshal(append(append([]byte(nil), raw...), raw...), decoded); err == nil {
			t.Fatal("duplicate guard change fields admitted")
		}
		unknown := protowire.AppendTag(append([]byte(nil), raw...), 3, protowire.BytesType)
		unknown = protowire.AppendBytes(unknown, []byte("unexpected"))
		if err := (strictCodec{}).Unmarshal(unknown, decoded); err == nil {
			t.Fatal("unknown guard change fields admitted")
		}
	}
}
