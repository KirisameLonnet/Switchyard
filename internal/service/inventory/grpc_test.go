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
