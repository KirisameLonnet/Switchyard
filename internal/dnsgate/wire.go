package dnsgate

import (
	"encoding/binary"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	minUDPPayload = 512
	maxUDPPayload = 1232
)

// parseResponse decodes the header, question and answer sections of an upstream
// reply. Authority and additional records are only checked structurally: a
// label such as the dotted SOA mailbox "zhangxi\.zhang" is legal DNS data which
// dnsmessage cannot represent, and these sections take no part in any decision.
// Answer names which cannot be represented still fail.
func parseResponse(wire []byte) (dnsmessage.Message, error) {
	var message dnsmessage.Message
	if err := checkStructure(wire); err != nil {
		return message, err
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(wire)
	if err != nil {
		return message, err
	}
	message.Header = header
	if message.Questions, err = parser.AllQuestions(); err != nil {
		return message, err
	}
	message.Answers, err = parser.AllAnswers()
	return message, err
}

// checkStructure bounds every counted record, name and data length by the
// message itself, without judging label contents.
func checkStructure(wire []byte) error {
	if len(wire) < 12 {
		return ErrUnverified
	}
	questions := int(binary.BigEndian.Uint16(wire[4:]))
	records := int(binary.BigEndian.Uint16(wire[6:])) + int(binary.BigEndian.Uint16(wire[8:])) + int(binary.BigEndian.Uint16(wire[10:]))
	off := 12
	for i := 0; i < questions+records; i++ {
		next, err := checkName(wire, off)
		if err != nil {
			return err
		}
		if i < questions {
			off = next + 4
		} else {
			if next+10 > len(wire) {
				return ErrUnverified
			}
			off = next + 10 + int(binary.BigEndian.Uint16(wire[next+8:]))
		}
		if off > len(wire) {
			return ErrUnverified
		}
	}
	return nil
}

// checkName follows one possibly compressed name, with the same pointer and
// length limits as dnsmessage, and returns the offset after it.
func checkName(wire []byte, off int) (int, error) {
	next, pointers, length := 0, 0, 0
	for {
		if off >= len(wire) {
			return 0, ErrUnverified
		}
		c := int(wire[off])
		off++
		switch c & 0xC0 {
		case 0x00:
			if c == 0 {
				if pointers == 0 {
					next = off
				}
				return next, nil
			}
			off += c
			length += c + 1
			if off > len(wire) || length >= 255 {
				return 0, ErrUnverified
			}
		case 0xC0:
			if off >= len(wire) {
				return 0, ErrUnverified
			}
			if pointers == 0 {
				next = off + 1
			}
			if pointers++; pointers > 10 {
				return 0, ErrUnverified
			}
			off = (c&0x3F)<<8 | int(wire[off])
		default:
			return 0, ErrUnverified
		}
	}
}

// requestOPT returns the EDNS(0) record of a request, if it has one.
func requestOPT(request dnsmessage.Message) (dnsmessage.ResourceHeader, bool) {
	for _, rr := range request.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			return rr.Header, true
		}
	}
	return dnsmessage.ResourceHeader{}, false
}

// replyOPT is the additional section of a reply built by the gate itself: empty
// without EDNS in the request, otherwise one OPT without options which copies
// the DO bit.
func replyOPT(request dnsmessage.Message) []dnsmessage.Resource {
	opt, ok := requestOPT(request)
	if !ok {
		return nil
	}
	var header dnsmessage.ResourceHeader
	if header.SetEDNS0(maxUDPPayload, dnsmessage.RCodeSuccess, opt.DNSSECAllowed()) != nil {
		return nil
	}
	return []dnsmessage.Resource{{Header: header, Body: &dnsmessage.OPTResource{}}}
}

// udpResponse truncates an answer which exceeds what the client can receive:
// its EDNS payload size clamped to [512, 1232], or 512 without EDNS.
func udpResponse(raw, answer []byte) []byte {
	if len(answer) <= minUDPPayload {
		return answer
	}
	var request dnsmessage.Message
	limit := minUDPPayload
	if request.Unpack(raw) == nil {
		if opt, ok := requestOPT(request); ok {
			limit = min(max(int(opt.Class), minUDPPayload), maxUDPPayload)
		}
	}
	if len(answer) <= limit {
		return answer
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(answer)
	if err != nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	header.Truncated = true
	truncated := dnsmessage.Message{Header: header, Questions: questions, Additionals: replyOPT(request)}
	packed, err := truncated.Pack()
	if err != nil {
		return failure(raw, request, dnsmessage.RCodeServerFailure)
	}
	return packed
}
