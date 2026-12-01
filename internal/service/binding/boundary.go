package binding

import (
	"fmt"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/service/strictmessage"
)

var messageLimits = strictmessage.Limits{MaxBytes: MaxRequestBytes, MaxDepth: 8, MaxList: 256}

func knownMessage(message protoreflect.Message) bool {
	return strictmessage.KnownMessage(message, messageLimits)
}
func validJSON(raw []byte, message proto.Message) bool {
	return strictmessage.ValidJSON(raw, message, messageLimits)
}

// DecodeGRPCRequest preserves the dedicated request allowlist on the shared
// listener while reusing the bounded, recursive configuration decoder.
func DecodeGRPCRequest(raw []byte, value any) error {
	var message proto.Message
	switch request := value.(type) {
	case *v1.BatchGetRoleBindingsRequest:
		message = request
	case *v1.GetRoleBindingRequest:
		message = request
	case *v1.PreviewRoleBindingRequest:
		message = request
	case *v1.SubmitRoleBindingRequest:
		message = request
	default:
		return fmt.Errorf("invalid binding request")
	}
	if message == nil || !message.ProtoReflect().IsValid() || !strictmessage.ValidWire(raw, message.ProtoReflect().Descriptor(), messageLimits) {
		return fmt.Errorf("invalid binding request")
	}
	return proto.Unmarshal(raw, message)
}
