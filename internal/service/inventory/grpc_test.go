package inventory

import (
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
)

func TestEnrolledPolicyTransportMarshalsResponses(t *testing.T) {
	for _, response := range []proto.Message{
		&v1.PollEnrolledDevicePolicyInstallResponse{Assignment: []byte(`{"permit":{}}`)},
		&v1.RecordOPNsenseReceiptResponse{},
		&v1.RecordOPNsenseReadinessResponse{},
		&v1.RecordOPNsenseConflictResponse{},
		&v1.RecordOpenWrtRoutedReceiptResponse{},
		&v1.RecordOpenWrtPolicyReadinessResponse{},
		&v1.PrepareRouteStageReceiptRecoveryResponse{Permit: []byte(`{"operationId":"stage-recover"}`)},
		&v1.ClaimPFScopeRetirementPeerResponse{Peer: []byte(`{"scope":{}}`), Permit: []byte(`{"phase":"protect"}`)},
		&v1.RecordPFScopeRetirementPeerResponse{},
	} {
		name := string(response.ProtoReflect().Descriptor().Name())
		t.Run(name, func(t *testing.T) {
			message, err := (subjectCodec{}).Marshal(response)
			if err != nil {
				t.Fatal(err)
			}
			decoded := response.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(message, decoded); err != nil || !proto.Equal(decoded, response) {
				t.Fatalf("unexpected installation response: %v, %v", decoded, err)
			}
		})
	}
}

func TestEnrolledPFScopeRetirementPeerWire(t *testing.T) {
	for _, request := range []proto.Message{
		&v1.ClaimPFScopeRetirementPeerRequest{},
		&v1.ClaimPFScopeRetirementPeerRequest{ExpectedPermit: []byte(`{"phase":"protect"}`)},
		&v1.RecordPFScopeRetirementPeerRequest{SignedReadback: []byte(`{"readback":{}}`)},
	} {
		t.Run(string(request.ProtoReflect().Descriptor().Name()), func(t *testing.T) {
			raw, err := proto.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			decoded := request.ProtoReflect().New().Interface()
			if err := (subjectCodec{}).Unmarshal(raw, decoded); err != nil || !proto.Equal(request, decoded) {
				t.Fatalf("retirement peer request did not reach its handler: %v", err)
			}
			unknownField := append(append([]byte(nil), raw...), 0x12, 0x00)
			if err := (subjectCodec{}).Unmarshal(unknownField, decoded); err == nil {
				t.Fatal("unknown retirement peer field passed the strict transport")
			}
		})
	}
}

func TestEnrolledRouteStageReceiptRecoveryWire(t *testing.T) {
	request := &v1.PrepareRouteStageReceiptRecoveryRequest{SignedReceipt: []byte(`{"receipt":{}}`)}
	raw, err := proto.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var read v1.PrepareRouteStageReceiptRecoveryRequest
	codec := subjectCodec{}
	if err := codec.Unmarshal(raw, &read); err != nil || !proto.Equal(request, &read) {
		t.Fatalf("enrolled recovery request did not reach its handler: %v", err)
	}
	duplicate := append(append([]byte(nil), raw...), raw...)
	if err := codec.Unmarshal(duplicate, &read); err == nil {
		t.Fatal("duplicate recovery receipts passed the strict transport")
	}
}
