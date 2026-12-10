//go:build linux

package linuxnft

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/shadowmode"
)

// ErrDrift means that the kernel generation changed before execution.
var ErrDrift = errors.New("nftables ruleset changed before the transaction")
var ErrUnavailable = errors.New("nftables transaction unavailable")
var ErrInvalidProgram = errors.New("invalid Linux forward block program")

const (
	transactionTimeout  = 2 * time.Second
	maxNativeBatchRules = 256
	// NF_DROP from Linux UAPI linux/netfilter.h.
	dropVerdict = 0
)

func openNFT(ctx context.Context) (*netlink.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	// One routed batch carries a complete interval set plus its acks. The
	// kernel caps both values; a smaller buffer only limits batch size.
	_ = conn.SetReadBuffer(nftSocketBuffer)
	_ = conn.SetWriteBuffer(nftSocketBuffer)
	deadline := time.Now().Add(transactionTimeout)
	if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, ErrUnavailable
	}
	return conn, nil
}

// nftSocketBuffer sizes the netlink socket for one maximum routed batch.
const nftSocketBuffer = 8 << 20

func readGeneration(conn *netlink.Conn) (uint32, error) {
	reply, err := conn.Execute(nftMessage(unix.NFT_MSG_GETGEN, netlink.Request, nil))
	if err != nil || len(reply) != 1 || reply[0].Header.Type != nftMessageType(unix.NFT_MSG_NEWGEN) || len(reply[0].Data) < 4 ||
		reply[0].Data[1] != unix.NFNETLINK_V0 {
		return 0, errors.Join(ErrUnavailable, err)
	}
	decoder, err := netlink.NewAttributeDecoder(reply[0].Data[4:])
	if err != nil {
		return 0, ErrUnavailable
	}
	decoder.ByteOrder = binary.BigEndian
	var gen uint32
	seen := false
	for decoder.Next() {
		if decoder.Type() != unix.NFTA_GEN_ID {
			continue
		}
		if seen {
			return 0, ErrUnavailable
		}
		seen = true
		gen = decoder.Uint32()
	}
	if !seen || gen == 0 || decoder.Err() != nil {
		// In a batch, generation zero would disable comparison.
		return 0, ErrUnavailable
	}
	return gen, nil
}

func replaceBlockChain(conn *netlink.Conn, generation uint32, program domain.LinuxBlockProgram) error {
	messages, err := blockBatch(generation, program)
	if err != nil {
		return err
	}
	return sendBatch(conn, messages)
}

func sendBatch(conn *netlink.Conn, messages []netlink.Message) error {
	// Shadow mode refuses here: this is the one function that installs a batch,
	// while validateNFTBatch stays available so a shadow run can check a
	// candidate without writing it.
	if err := shadowmode.Write(); err != nil {
		return errors.Join(ErrInvalidProgram, err)
	}
	return sendNFTRequests(conn, messages, len(messages)-1)
}

// validateNFTBatch sends the exact rule requests without NFNL_MSG_BATCH_END.
// Linux validates and aborts a complete datagram without that terminator.
func validateNFTBatch(conn *netlink.Conn, messages []netlink.Message) error {
	if len(messages) < 3 || messages[0].Header.Type != unix.NFNL_MSG_BATCH_BEGIN ||
		messages[len(messages)-1].Header.Type != unix.NFNL_MSG_BATCH_END {
		return ErrInvalidProgram
	}
	pending := messages[:len(messages)-1]
	for _, message := range pending[1:] {
		if message.Header.Type == unix.NFNL_MSG_BATCH_BEGIN || message.Header.Type == unix.NFNL_MSG_BATCH_END {
			return ErrInvalidProgram
		}
	}
	return sendNFTRequests(conn, pending, len(pending))
}

func sendNFTRequests(conn *netlink.Conn, messages []netlink.Message, ackEnd int) error {
	request, err := conn.SendMessages(messages)
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	ack := make(map[uint32]struct{}, ackEnd-1)
	for _, message := range request[1:ackEnd] {
		ack[message.Header.Sequence] = struct{}{}
	}
	for len(ack) > 0 {
		responses, err := conn.Receive()
		if errors.Is(err, unix.ERESTART) || errors.Is(err, unix.EAGAIN) {
			return errors.Join(ErrDrift, err)
		}
		if err != nil {
			return errors.Join(ErrUnavailable, err)
		}
		if len(responses) == 0 {
			return errors.Join(ErrUnavailable, io.ErrUnexpectedEOF)
		}
		for _, response := range responses {
			sequence := response.Header.Sequence
			if _, ok := ack[sequence]; !ok || response.Header.Type != netlink.Error || len(response.Data) < 4 ||
				binary.NativeEndian.Uint32(response.Data) != 0 {
				if response.Header.Type == netlink.Error && len(response.Data) >= 4 {
					code := int32(binary.NativeEndian.Uint32(response.Data))
					if code < 0 {
						return errors.Join(ErrUnavailable, unix.Errno(-code))
					}
				}
				return ErrUnavailable
			}
			delete(ack, sequence)
		}
	}
	return nil
}

func blockBatch(generation uint32, program domain.LinuxBlockProgram) ([]netlink.Message, error) {
	if generation == 0 || !validName(program.Table, 255) || !validName(program.Chain, 255) ||
		len(program.Drop) == 0 && program.Removal == nil || len(program.Drop) > maxNativeBatchRules {
		return nil, ErrInvalidProgram
	}
	rules, err := compiler.LinuxBlockRules(program)
	if err != nil {
		return nil, ErrInvalidProgram
	}
	batch := make([]netlink.Message, 0, len(rules)+3)
	start, flush, err := replaceChainMessages(generation, program.Table, program.Chain)
	if err != nil {
		return nil, err
	}
	batch = append(batch, start, flush)
	for _, rule := range rules {
		block := rule.Source
		if !validInterface(block.Interface) || !validSource(block.Source) {
			return nil, ErrInvalidProgram
		}
		encoded, err := encodeScopedForwardBlock(program.Table, program.Chain, rule)
		if err != nil {
			return nil, err
		}
		batch = append(batch, appendRuleMessage(encoded))
	}
	return append(batch, batchBoundary(unix.NFNL_MSG_BATCH_END, nil)), nil
}

func replaceChainMessages(generation uint32, table, chain string) (netlink.Message, netlink.Message, error) {
	gen := nftAttributes()
	gen.Uint32(unix.NFNL_BATCH_GENID, generation)
	boundary, firstErr := gen.Encode()
	selection := nftAttributes()
	selection.String(unix.NFTA_RULE_TABLE, table)
	selection.String(unix.NFTA_RULE_CHAIN, chain)
	flush, secondErr := selection.Encode()
	if generation == 0 || firstErr != nil || secondErr != nil {
		return netlink.Message{}, netlink.Message{}, ErrInvalidProgram
	}
	return batchBoundary(unix.NFNL_MSG_BATCH_BEGIN, boundary), nftMessage(unix.NFT_MSG_DELRULE, netlink.Request|netlink.Acknowledge, flush), nil
}

func appendRuleMessage(encoded []byte) netlink.Message {
	return nftMessage(unix.NFT_MSG_NEWRULE, netlink.Request|netlink.Acknowledge|netlink.Create|netlink.Append, encoded)
}

func nftMessageType(kind uint8) netlink.HeaderType {
	return netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | uint16(kind))
}

func nftMessage(kind uint8, flags netlink.HeaderFlags, attributes []byte) netlink.Message {
	family := byte(unix.NFPROTO_INET)
	if kind == unix.NFT_MSG_GETGEN {
		family = unix.NFPROTO_UNSPEC
	}
	return netlink.Message{Header: netlink.Header{Type: nftMessageType(kind), Flags: flags},
		Data: append([]byte{family, unix.NFNETLINK_V0, 0, 0}, attributes...)}
}

func batchBoundary(kind netlink.HeaderType, attributes []byte) netlink.Message {
	return netlink.Message{Header: netlink.Header{Type: kind, Flags: netlink.Request},
		Data: append([]byte{unix.NFPROTO_UNSPEC, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES}, attributes...)}
}

func nftAttributes() *netlink.AttributeEncoder {
	a := netlink.NewAttributeEncoder()
	a.ByteOrder = binary.BigEndian
	return a
}

func encodeForwardBlock(table, chain string, block domain.LinuxForwardBlock) ([]byte, error) {
	return encodeScopedForwardBlock(table, chain, compiler.LinuxBlockRule{Source: block})
}

func encodeScopedForwardBlock(table, chain string, rule compiler.LinuxBlockRule) ([]byte, error) {
	block := rule.Source
	return encodeRule(table, chain, func(list *netlink.AttributeEncoder) error {
		metaCompare(list, unix.NFT_META_IIFNAME, append([]byte(block.Interface), 0))
		address := block.Source.Addr()
		family, offset := byte(unix.NFPROTO_IPV6), uint32(8)
		if address.Is4() {
			family, offset = unix.NFPROTO_IPV4, 12
		}
		metaCompare(list, unix.NFT_META_NFPROTO, []byte{family})
		appendBlockPrefix(list, block.Source, offset)
		if rule.Destination.IsValid() {
			if rule.Destination.Addr().BitLen() != address.BitLen() {
				return ErrInvalidProgram
			}
			destinationOffset := uint32(24)
			if address.Is4() {
				destinationOffset = 16
			}
			appendBlockPrefix(list, rule.Destination, destinationOffset)
		}
		verdict := int32(dropVerdict)
		if rule.Return {
			verdict = unix.NFT_RETURN
		}
		appendVerdict(list, verdict)
		return nil
	})
}

func appendBlockPrefix(list *netlink.AttributeEncoder, prefix netip.Prefix, offset uint32) {
	address := prefix.Addr()
	width := address.BitLen()
	addExpression(list, "payload", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_PAYLOAD_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_PAYLOAD_BASE, unix.NFT_PAYLOAD_NETWORK_HEADER)
		args.Uint32(unix.NFTA_PAYLOAD_OFFSET, offset)
		args.Uint32(unix.NFTA_PAYLOAD_LEN, uint32(width/8))
		return nil
	})
	if prefix.Bits() != width {
		addExpression(list, "bitwise", func(args *netlink.AttributeEncoder) error {
			args.Uint32(unix.NFTA_BITWISE_SREG, unix.NFT_REG_1)
			args.Uint32(unix.NFTA_BITWISE_DREG, unix.NFT_REG_1)
			args.Uint32(unix.NFTA_BITWISE_LEN, uint32(width/8))
			setValue(args, unix.NFTA_BITWISE_MASK, net.CIDRMask(prefix.Bits(), width))
			setValue(args, unix.NFTA_BITWISE_XOR, make([]byte, width/8))
			return nil
		})
	}
	compareRegister(list, address.AsSlice())
}

func encodeRule(table, chain string, expressions func(*netlink.AttributeEncoder) error) ([]byte, error) {
	rule := nftAttributes()
	rule.String(unix.NFTA_RULE_TABLE, table)
	rule.String(unix.NFTA_RULE_CHAIN, chain)
	rule.Nested(unix.NFTA_RULE_EXPRESSIONS, expressions)
	return rule.Encode()
}

func appendVerdict(list *netlink.AttributeEncoder, code int32) {
	addExpression(list, "immediate", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_IMMEDIATE_DREG, unix.NFT_REG_VERDICT)
		args.Nested(unix.NFTA_IMMEDIATE_DATA, func(data *netlink.AttributeEncoder) error {
			data.Nested(unix.NFTA_DATA_VERDICT, func(verdict *netlink.AttributeEncoder) error {
				verdict.Uint32(unix.NFTA_VERDICT_CODE, uint32(code))
				return nil
			})
			return nil
		})
		return nil
	})
}

func addExpression(list *netlink.AttributeEncoder, name string, args func(*netlink.AttributeEncoder) error) {
	list.Nested(unix.NFTA_LIST_ELEM, func(expression *netlink.AttributeEncoder) error {
		expression.String(unix.NFTA_EXPR_NAME, name)
		expression.Nested(unix.NFTA_EXPR_DATA, args)
		return nil
	})
}

func metaCompare(list *netlink.AttributeEncoder, key uint32, value []byte) {
	loadMeta(list, key)
	compareRegister(list, value)
}

func loadMeta(list *netlink.AttributeEncoder, key uint32) {
	addExpression(list, "meta", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_META_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_META_KEY, key)
		return nil
	})
}

func compareRegister(list *netlink.AttributeEncoder, value []byte) {
	compareRegisterOp(list, unix.NFT_CMP_EQ, value)
}

func compareRegisterOp(list *netlink.AttributeEncoder, operation uint32, value []byte) {
	addExpression(list, "cmp", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_CMP_SREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_CMP_OP, operation)
		setValue(args, unix.NFTA_CMP_DATA, value)
		return nil
	})
}

func setValue(a *netlink.AttributeEncoder, field uint16, value []byte) {
	a.Nested(field, func(data *netlink.AttributeEncoder) error {
		data.Bytes(unix.NFTA_DATA_VALUE, value)
		return nil
	})
}

func validName(value string, limit int) bool {
	return value != "" && len(value) <= limit && strings.IndexFunc(value, func(ch rune) bool {
		return !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.')
	}) < 0
}

func validInterface(value string) bool {
	return validName(value, unix.IFNAMSIZ-1) && value != "." && value != ".."
}

func validSource(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix == prefix.Masked() && !prefix.Addr().Is4In6()
}
