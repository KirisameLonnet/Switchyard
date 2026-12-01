package egress

import (
	"fmt"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/service/strictmessage"
)

var messageLimits = strictmessage.Limits{MaxBytes: MaxRequestBytes, MaxDepth: 8, MaxList: 2}

func knownMessage(message protoreflect.Message) bool {
	return strictmessage.KnownMessage(message, messageLimits)
}
func validJSON(raw []byte, message proto.Message) bool {
	return strictmessage.ValidJSON(raw, message, messageLimits)
}

func DecodeGRPCRequest(raw []byte, value any) error {
	var message proto.Message
	switch request := value.(type) {
	case *v1.GetEgressTargetRequest:
		message = request
	case *v1.PreviewEgressTargetRequest:
		message = request
	case *v1.SubmitEgressTargetRequest:
		message = request
	default:
		return fmt.Errorf("invalid egress target request")
	}
	if message == nil || !message.ProtoReflect().IsValid() || !strictmessage.ValidWire(raw, message.ProtoReflect().Descriptor(), messageLimits) {
		return fmt.Errorf("invalid egress target request")
	}
	return proto.Unmarshal(raw, message)
}
