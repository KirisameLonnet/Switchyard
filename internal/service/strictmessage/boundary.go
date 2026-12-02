// Package strictmessage validates the bounded protobuf request subset used by
// typed configuration APIs before decoding can collapse ambiguous fields.
package strictmessage

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

type Limits struct{ MaxBytes, MaxDepth, MaxList int }

func (l Limits) valid() bool { return l.MaxBytes > 0 && l.MaxDepth > 0 && l.MaxList > 0 }

func KnownMessage(message protoreflect.Message, limits Limits) bool {
	return limits.valid() && knownNested(message, 0, limits)
}

func knownNested(message protoreflect.Message, depth int, limits Limits) bool {
	if depth > limits.MaxDepth || !message.IsValid() || len(message.GetUnknown()) != 0 {
		return false
	}
	valid := true
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		if field.IsList() && value.List().Len() > limits.MaxList {
			valid = false
			return false
		}
		if field.Kind() == protoreflect.MessageKind {
			if field.IsList() {
				list := value.List()
				for i := 0; i < list.Len(); i++ {
					if !knownNested(list.Get(i).Message(), depth+1, limits) {
						valid = false
						return false
					}
				}
			} else if !knownNested(value.Message(), depth+1, limits) {
				valid = false
				return false
			}
		} else if field.Kind() == protoreflect.EnumKind {
			if field.IsList() {
				for i := 0; i < value.List().Len(); i++ {
					if field.Enum().Values().ByNumber(value.List().Get(i).Enum()) == nil {
						valid = false
						return false
					}
				}
			} else if field.Enum().Values().ByNumber(value.Enum()) == nil {
				valid = false
				return false
			}
		}
		return true
	})
	return valid
}

func ValidWire(raw []byte, descriptor protoreflect.MessageDescriptor, limits Limits) bool {
	return limits.valid() && len(raw) <= limits.MaxBytes && validWire(raw, descriptor, 0, limits)
}

func validWire(raw []byte, descriptor protoreflect.MessageDescriptor, depth int, limits Limits) bool {
	if depth > limits.MaxDepth {
		return false
	}
	seen := map[protowire.Number]bool{}
	counts := map[protowire.Number]int{}
	oneofs := map[protoreflect.FullName]bool{}
	for len(raw) > 0 {
		number, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return false
		}
		raw = raw[n:]
		field := descriptor.Fields().ByNumber(protoreflect.FieldNumber(number))
		if field == nil || seen[number] && !field.IsList() {
			return false
		}
		seen[number] = true
		if field.IsList() {
			counts[number]++
			if counts[number] > limits.MaxList {
				return false
			}
		}
		if oneof := field.ContainingOneof(); oneof != nil {
			if oneofs[oneof.FullName()] {
				return false
			}
			oneofs[oneof.FullName()] = true
		}
		switch field.Kind() {
		case protoreflect.StringKind, protoreflect.MessageKind:
			if kind != protowire.BytesType {
				return false
			}
			value, size := protowire.ConsumeBytes(raw)
			if size < 0 {
				return false
			}
			if field.Kind() == protoreflect.MessageKind && !validWire(value, field.Message(), depth+1, limits) {
				return false
			}
			raw = raw[size:]
		case protoreflect.Uint32Kind, protoreflect.Uint64Kind, protoreflect.BoolKind, protoreflect.EnumKind:
			if kind == protowire.BytesType && field.IsPacked() {
				values, size := protowire.ConsumeBytes(raw)
				if size < 0 || len(values) == 0 {
					return false
				}
				counts[number]--
				for len(values) != 0 {
					n := scalarWireSize(values, field)
					counts[number]++
					if n < 0 || counts[number] > limits.MaxList {
						return false
					}
					values = values[n:]
				}
				raw = raw[size:]
				continue
			}
			if kind != protowire.VarintType {
				return false
			}
			size := scalarWireSize(raw, field)
			if size < 0 {
				return false
			}
			raw = raw[size:]
		default:
			return false
		}
	}
	return true
}

func scalarWireSize(raw []byte, field protoreflect.FieldDescriptor) int {
	value, size := protowire.ConsumeVarint(raw)
	if size < 0 || size != protowire.SizeVarint(value) ||
		field.Kind() == protoreflect.Uint32Kind && value > 1<<32-1 ||
		field.Kind() == protoreflect.BoolKind && value > 1 ||
		field.Kind() == protoreflect.EnumKind && (value > 1<<31-1 || field.Enum().Values().ByNumber(protoreflect.EnumNumber(value)) == nil) {
		return -1
	}
	return size
}

func ValidJSON(raw []byte, message proto.Message, limits Limits) bool {
	if !limits.valid() || len(raw) > limits.MaxBytes || !utf8.Valid(raw) || !validUnicode(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !jsonObject(decoder, message.ProtoReflect().Descriptor(), 0, limits) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func jsonObject(decoder *json.Decoder, descriptor protoreflect.MessageDescriptor, depth int, limits Limits) bool {
	if depth > limits.MaxDepth {
		return false
	}
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[protoreflect.FieldNumber]bool{}
	oneofs := map[protoreflect.FullName]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return false
		}
		field := descriptor.Fields().ByJSONName(key)
		if field == nil || field.JSONName() != key || seen[field.Number()] {
			return false
		}
		seen[field.Number()] = true
		if oneof := field.ContainingOneof(); oneof != nil {
			if oneofs[oneof.FullName()] {
				return false
			}
			oneofs[oneof.FullName()] = true
		}
		if field.IsList() {
			token, err = decoder.Token()
			if err != nil || token != json.Delim('[') {
				return false
			}
			count := 0
			for decoder.More() {
				count++
				if count > limits.MaxList || !jsonValue(decoder, field, depth, limits) {
					return false
				}
			}
			token, err = decoder.Token()
			if err != nil || token != json.Delim(']') {
				return false
			}
		} else if !jsonValue(decoder, field, depth, limits) {
			return false
		}
	}
	token, err = decoder.Token()
	return err == nil && token == json.Delim('}')
}

func jsonValue(decoder *json.Decoder, field protoreflect.FieldDescriptor, depth int, limits Limits) bool {
	if field.Kind() == protoreflect.MessageKind {
		return jsonObject(decoder, field.Message(), depth+1, limits)
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return false
	}
	switch field.Kind() {
	case protoreflect.StringKind:
		_, ok := token.(string)
		return ok
	case protoreflect.EnumKind:
		value, ok := token.(string)
		return ok && field.Enum().Values().ByName(protoreflect.Name(value)) != nil
	case protoreflect.BoolKind:
		_, ok := token.(bool)
		return ok
	case protoreflect.Uint32Kind:
		value, ok := token.(json.Number)
		if !ok {
			return false
		}
		number, err := strconv.ParseUint(value.String(), 10, 32)
		return err == nil && strconv.FormatUint(number, 10) == value.String()
	case protoreflect.Uint64Kind:
		value, ok := token.(string)
		if !ok {
			return false
		}
		number, err := strconv.ParseUint(value, 10, 64)
		return err == nil && strconv.FormatUint(number, 10) == value
	default:
		return false
	}
}

func validUnicode(raw []byte) bool {
	quoted := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '"' {
			quoted = !quoted
			continue
		}
		if !quoted || raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		value, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		if value >= 0xd800 && value <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !quoted
}
