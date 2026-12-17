//go:build linux

package linuxnft

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrRoutedProgram = errors.New("invalid Linux routed program")

type routeStage int

const (
	installForwarding routeStage = iota + 1
	installPrerouting
)

func routedBatch(generation uint32, program domain.LinuxRoutedProgram, stage routeStage) ([]netlink.Message, error) {
	return routedBatchWithComment(generation, program, stage, "")
}

func routedBatchWithComment(generation uint32, program domain.LinuxRoutedProgram, stage routeStage, comment string) ([]netlink.Message, error) {
	if comment != "" && !validRoutedActivationComment(comment) &&
		(stage != installForwarding || !validRoutedTransitionComment(comment)) &&
		(stage != installForwarding || len(program.Routes) != 0 || !validRoutedProtectionComment(comment)) {
		return nil, ErrRoutedProgram
	}
	if _, _, err := compiler.RenderLinuxHostRouteNFT(program); err != nil {
		return nil, ErrRoutedProgram
	}
	scopeRules, err := compiler.LinuxRoutedScopeRules(program)
	if err != nil {
		return nil, ErrRoutedProgram
	}
	chain := program.Forwarding
	switch stage {
	case installForwarding:
	case installPrerouting:
		chain = program.Prerouting
	default:
		return nil, ErrRoutedProgram
	}
	start, flush, err := replaceChainMessages(generation, chain.Table, chain.Chain)
	if err != nil {
		return nil, err
	}
	batch := []netlink.Message{start, flush}
	if stage == installForwarding {
		// The forwarding chain is being fully replaced, so every owned set the
		// new program no longer references is removed in this same batch.
		// Sets are content-addressed, so a member change installs a new set and
		// the old one would otherwise leak until the table is flushed.
		owned := make(map[string]bool, len(program.AddressSets))
		for _, set := range program.AddressSets {
			owned[set.Name] = true
		}
		for _, name := range program.StaleAddressSets {
			if owned[name] || !compiler.ValidRoutedAddressSetName(name) {
				continue
			}
			message, err := deleteRoutedAddressSet(chain.Table, name)
			if err != nil {
				return nil, err
			}
			batch = append(batch, message)
		}
	}
	setIDs := make(map[string]uint32, len(program.AddressSets))
	if stage == installForwarding {
		// Sets are created before any rule references them. The set name is
		// content-addressed, so an already installed identical set is an
		// idempotent upsert and the complete replacement stays in one batch.
		for i, set := range program.AddressSets {
			id := uint32(i + 1)
			setIDs[set.Name] = id
			messages, err := encodeRoutedAddressSet(chain.Table, set, id)
			if err != nil {
				return nil, err
			}
			batch = append(batch, messages...)
		}
	}
	add := func(rule []byte, err error) error {
		if err != nil {
			return ErrRoutedProgram
		}
		if comment != "" {
			userdata := nftAttributes()
			// libnftnl encodes NFTNL_UDATA_RULE_COMMENT as type
			// zero, string length including NUL, then the string.
			payload := append([]byte{0, byte(len(comment) + 1)}, comment...)
			userdata.Bytes(unix.NFTA_RULE_USERDATA, append(payload, 0))
			raw, err := userdata.Encode()
			if err != nil {
				return ErrRoutedProgram
			}
			rule = append(rule, raw...)
		}
		batch = append(batch, appendRuleMessage(rule))
		return nil
	}
	addScopeRule := func(rule compiler.LinuxBlockRule) error {
		if rule.Destination.IsValid() && rule.Destination.Bits() == 0 {
			rule.Destination = netip.Prefix{}
		}
		return add(encodeScopedForwardBlock(chain.Table, chain.Chain, rule))
	}
	if stage == installForwarding {
		for _, rule := range scopeRules {
			if rule.Return {
				if err := addScopeRule(rule); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, route := range program.Routes {
		setID := uint32(0)
		if stage == installForwarding {
			setID = setIDs[route.DestinationSet]
		}
		if group, selected := compiler.SelectorOf(program, route); selected && stage == installPrerouting {
			// The group decides the mark and leaves from the selected
			// candidate, so no later rule can reclassify the packet.
			encoded, err := encodeSelectorDispatch(chain, route, group)
			if err != nil {
				return nil, err
			}
			if err := add(encoded, nil); err != nil {
				return nil, err
			}
			continue
		}
		if group, selected := compiler.SelectorOf(program, route); selected {
			for _, candidate := range group.Candidates {
				encoded, err := encodeSelectorGuard(chain, route, program.GuardNextHop, candidate, setID)
				if err != nil {
					return nil, err
				}
				if err := add(encoded, nil); err != nil {
					return nil, err
				}
			}
			continue
		}
		if err := add(encodeRouteSelection(chain, route, stage, program.GuardNextHop, setIDs)); err != nil {
			return nil, err
		}
	}
	if stage == installForwarding {
		for _, rule := range scopeRules {
			if !rule.Return {
				if err := addScopeRule(rule); err != nil {
					return nil, err
				}
			}
		}
	}
	return append(batch, batchBoundary(unix.NFNL_MSG_BATCH_END, nil)), nil
}

func encodeRouteSelection(chain domain.LinuxRouteChain, route domain.LinuxRouteSelection, stage routeStage, guardNextHop bool,
	setIDs map[string]uint32,
) ([]byte, error) {
	return encodeRule(chain.Table, chain.Chain, func(list *netlink.AttributeEncoder) error {
		metaCompare(list, unix.NFT_META_IIFNAME, append([]byte(route.Ingress), 0))
		family := byte(unix.NFPROTO_IPV6)
		if route.Source.Is4() {
			family = unix.NFPROTO_IPV4
		}
		metaCompare(list, unix.NFT_META_NFPROTO, []byte{family})
		compareRoutedAddress(list, route.Source, route.SourceLast, 12, 8)
		compareRouteDestination(list, route, setIDs[route.DestinationSet])
		loadMeta(list, unix.NFT_META_LEN)
		addExpression(list, "byteorder", func(args *netlink.AttributeEncoder) error {
			args.Uint32(unix.NFTA_BYTEORDER_SREG, unix.NFT_REG_1)
			args.Uint32(unix.NFTA_BYTEORDER_DREG, unix.NFT_REG_1)
			args.Uint32(unix.NFTA_BYTEORDER_OP, unix.NFT_BYTEORDER_HTON)
			args.Uint32(unix.NFTA_BYTEORDER_LEN, 4)
			args.Uint32(unix.NFTA_BYTEORDER_SIZE, 4)
			return nil
		})
		compareRegisterOp(list, unix.NFT_CMP_LTE, binary.BigEndian.AppendUint32(nil, route.MaxPacketBytes))
		if route.DNSSet != "" {
			loadRoutedAddress(list, route.Destination, 16, 24)
			addExpression(list, "lookup", func(args *netlink.AttributeEncoder) error {
				args.Uint32(unix.NFTA_LOOKUP_SREG, unix.NFT_REG_1)
				args.String(unix.NFTA_LOOKUP_SET, route.DNSSet)
				return nil
			})
		}
		if route.Transport != nil {
			compareTransport(list, *route.Transport)
		} else if route.IPProtocol != nil {
			metaCompare(list, unix.NFT_META_L4PROTO, []byte{*route.IPProtocol})
		}
		if stage == installForwarding {
			metaCompare(list, unix.NFT_META_OIFNAME, append([]byte(route.Egress), 0))
			loadMeta(list, unix.NFT_META_MARK)
			maskRegister(list, route.Mask, 0)
			compareRegister(list, binary.NativeEndian.AppendUint32(nil, route.Mark))
			if guardNextHop {
				if route.UsesDynamicNextHop() {
					compareDynamicNextHop(list, route.Destination.Is4())
				} else {
					compareNextHop(list, route.NativeNextHop())
				}
			}
		} else {
			loadMeta(list, unix.NFT_META_MARK)
			// These bits are disjoint, so XOR encodes the renderer's OR.
			maskRegister(list, ^route.Mask, route.Mark)
			addExpression(list, "meta", func(args *netlink.AttributeEncoder) error {
				args.Uint32(unix.NFTA_META_SREG, unix.NFT_REG_1)
				args.Uint32(unix.NFTA_META_KEY, unix.NFT_META_MARK)
				return nil
			})
		}
		appendVerdict(list, unix.NFT_RETURN)
		return nil
	})
}

func compareTransport(list *netlink.AttributeEncoder, transport domain.LinuxRoutedTransport) {
	metaCompare(list, unix.NFT_META_L4PROTO, []byte{transport.Protocol})
	addExpression(list, "payload", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_PAYLOAD_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_PAYLOAD_BASE, unix.NFT_PAYLOAD_TRANSPORT_HEADER)
		args.Uint32(unix.NFTA_PAYLOAD_OFFSET, 2)
		args.Uint32(unix.NFTA_PAYLOAD_LEN, 2)
		return nil
	})
	first := binary.BigEndian.AppendUint16(nil, transport.First)
	if transport.First == transport.Last {
		compareRegister(list, first)
		return
	}
	compareRegisterRange(list, first, binary.BigEndian.AppendUint16(nil, transport.Last))
}

func compareRegisterRange(list *netlink.AttributeEncoder, first, last []byte) {
	addExpression(list, "range", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_RANGE_SREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_RANGE_OP, unix.NFT_RANGE_EQ)
		setValue(args, unix.NFTA_RANGE_FROM_DATA, first)
		setValue(args, unix.NFTA_RANGE_TO_DATA, last)
		return nil
	})
}

func compareNextHop(list *netlink.AttributeEncoder, gateway netip.Addr) {
	key := uint32(unix.NFT_RT_NEXTHOP6)
	if gateway.Is4() {
		key = unix.NFT_RT_NEXTHOP4
	}
	addExpression(list, "rt", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_RT_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_RT_KEY, key)
		return nil
	})
	compareRegister(list, gateway.AsSlice())
}

func compareDynamicNextHop(list *netlink.AttributeEncoder, ipv4 bool) {
	width, offset, key := uint32(16), uint32(24), uint32(unix.NFT_RT_NEXTHOP6)
	if ipv4 {
		width, offset, key = 4, 16, unix.NFT_RT_NEXTHOP4
	}
	addExpression(list, "payload", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_PAYLOAD_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_PAYLOAD_BASE, unix.NFT_PAYLOAD_NETWORK_HEADER)
		args.Uint32(unix.NFTA_PAYLOAD_OFFSET, offset)
		args.Uint32(unix.NFTA_PAYLOAD_LEN, width)
		return nil
	})
	addExpression(list, "rt", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_RT_DREG, unix.NFT_REG_2)
		args.Uint32(unix.NFTA_RT_KEY, key)
		return nil
	})
	addExpression(list, "bitwise", func(args *netlink.AttributeEncoder) error {
		// Linux v6.18 nf_tables.h. The pinned x/sys does not expose the
		// two-register XOR operation and its attributes.
		const nftBitwiseXOR, nftaBitwiseOp, nftaBitwiseSreg2 = 5, 6, 8
		args.Uint32(unix.NFTA_BITWISE_SREG, unix.NFT_REG_1)
		args.Uint32(nftaBitwiseSreg2, unix.NFT_REG_2)
		args.Uint32(unix.NFTA_BITWISE_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_BITWISE_LEN, width)
		args.Uint32(nftaBitwiseOp, nftBitwiseXOR)
		return nil
	})
	compareRegister(list, make([]byte, width))
}

func compareRoutedAddress(list *netlink.AttributeEncoder, first, last netip.Addr, ipv4Offset, ipv6Offset uint32) {
	loadRoutedAddress(list, first, ipv4Offset, ipv6Offset)
	if last.IsValid() {
		compareRegisterRange(list, first.AsSlice(), last.AsSlice())
	} else {
		compareRegister(list, first.AsSlice())
	}
}

func loadRoutedAddress(list *netlink.AttributeEncoder, first netip.Addr, ipv4Offset, ipv6Offset uint32) {
	offset := ipv6Offset
	if first.Is4() {
		offset = ipv4Offset
	}
	addExpression(list, "payload", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_PAYLOAD_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_PAYLOAD_BASE, unix.NFT_PAYLOAD_NETWORK_HEADER)
		args.Uint32(unix.NFTA_PAYLOAD_OFFSET, offset)
		args.Uint32(unix.NFTA_PAYLOAD_LEN, uint32(first.BitLen()/8))
		return nil
	})
}

func maskRegister(list *netlink.AttributeEncoder, mask, xor uint32) {
	addExpression(list, "bitwise", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_BITWISE_SREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_BITWISE_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_BITWISE_LEN, 4)
		setValue(args, unix.NFTA_BITWISE_MASK, binary.NativeEndian.AppendUint32(nil, mask))
		setValue(args, unix.NFTA_BITWISE_XOR, binary.NativeEndian.AppendUint32(nil, xor))
		return nil
	})
}

// encodeSelectorDispatch matches one routed pair and transfers control to the
// policy group. The group chain sets the mark and never returns, so the
// following rules cannot reclassify the packet.
func encodeSelectorDispatch(chain domain.LinuxRouteChain, route domain.LinuxRouteSelection,
	group domain.LinuxSelectorGroup,
) ([]byte, error) {
	return encodeRule(chain.Table, chain.Chain, func(list *netlink.AttributeEncoder) error {
		if err := appendRouteMatches(list, route, 0); err != nil {
			return err
		}
		appendVerdictChain(list, unix.NFT_GOTO, compiler.LinuxSelectorGroupName(group.ID))
		return nil
	})
}

// encodeSelectorGuard admits one preinstalled candidate in the forwarding
// chain. Every candidate is guarded so a switch never needs a recompile.
func encodeSelectorGuard(chain domain.LinuxRouteChain, route domain.LinuxRouteSelection, guardNextHop bool,
	candidate domain.LinuxSelectorCandidate, setID uint32,
) ([]byte, error) {
	return encodeRule(chain.Table, chain.Chain, func(list *netlink.AttributeEncoder) error {
		if err := appendRouteMatches(list, route, setID); err != nil {
			return err
		}
		if err := appendRoutePayloadMatches(list, route); err != nil {
			return err
		}
		metaCompare(list, unix.NFT_META_OIFNAME, append([]byte(candidate.Interface), 0))
		loadMeta(list, unix.NFT_META_MARK)
		maskRegister(list, candidate.Mask, 0)
		compareRegister(list, binary.NativeEndian.AppendUint32(nil, candidate.Mark))
		if guardNextHop && !route.DeviceRoute {
			if candidate.WireGuard != nil {
				compareDynamicNextHop(list, route.Destination.Is4())
			} else {
				compareNextHop(list, candidate.Gateway)
			}
		}
		appendVerdict(list, unix.NFT_RETURN)
		return nil
	})
}

// appendRouteMatches writes the shared ingress and address predicates.
func appendRouteMatches(list *netlink.AttributeEncoder, route domain.LinuxRouteSelection, setID uint32) error {
	metaCompare(list, unix.NFT_META_IIFNAME, append([]byte(route.Ingress), 0))
	family := byte(unix.NFPROTO_IPV6)
	if route.Source.Is4() {
		family = unix.NFPROTO_IPV4
	}
	metaCompare(list, unix.NFT_META_NFPROTO, []byte{family})
	compareRoutedAddress(list, route.Source, route.SourceLast, 12, 8)
	compareRouteDestination(list, route, setID)
	return nil
}

// compareRouteDestination matches either one address interval or the members
// of the program set the route names.
func compareRouteDestination(list *netlink.AttributeEncoder, route domain.LinuxRouteSelection, setID uint32) {
	if route.DestinationSet != "" {
		loadRoutedAddress(list, route.Source, 16, 24)
		compareRoutedAddressSet(list, route.DestinationSet, setID)
		return
	}
	compareRoutedAddress(list, route.Destination, route.DestinationLast, 16, 24)
}

// appendRoutePayloadMatches writes the packet bound and transport predicates.
func appendRoutePayloadMatches(list *netlink.AttributeEncoder, route domain.LinuxRouteSelection) error {
	loadMeta(list, unix.NFT_META_LEN)
	addExpression(list, "byteorder", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_BYTEORDER_SREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_BYTEORDER_DREG, unix.NFT_REG_1)
		args.Uint32(unix.NFTA_BYTEORDER_OP, unix.NFT_BYTEORDER_HTON)
		args.Uint32(unix.NFTA_BYTEORDER_LEN, 4)
		args.Uint32(unix.NFTA_BYTEORDER_SIZE, 4)
		return nil
	})
	compareRegisterOp(list, unix.NFT_CMP_LTE, binary.BigEndian.AppendUint32(nil, route.MaxPacketBytes))
	if route.DNSSet != "" {
		loadRoutedAddress(list, route.Destination, 16, 24)
		addExpression(list, "lookup", func(args *netlink.AttributeEncoder) error {
			args.Uint32(unix.NFTA_LOOKUP_SREG, unix.NFT_REG_1)
			args.String(unix.NFTA_LOOKUP_SET, route.DNSSet)
			return nil
		})
	}
	if route.Transport != nil {
		compareTransport(list, *route.Transport)
	} else if route.IPProtocol != nil {
		metaCompare(list, unix.NFT_META_L4PROTO, []byte{*route.IPProtocol})
	}
	return nil
}

func appendVerdictChain(list *netlink.AttributeEncoder, code int32, chain string) {
	addExpression(list, "immediate", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_IMMEDIATE_DREG, unix.NFT_REG_VERDICT)
		args.Nested(unix.NFTA_IMMEDIATE_DATA, func(data *netlink.AttributeEncoder) error {
			data.Nested(unix.NFTA_DATA_VERDICT, func(verdict *netlink.AttributeEncoder) error {
				verdict.Uint32(unix.NFTA_VERDICT_CODE, uint32(code))
				verdict.String(unix.NFTA_VERDICT_CHAIN, chain)
				return nil
			})
			return nil
		})
		return nil
	})
}

// joinedPairBatch builds the guard and the classifier as one transaction with a
// single begin and end. A set the new program no longer references is deleted
// last: both chains reference an owned set, so deleting it before the
// classifier rules are replaced would make the kernel refuse the whole batch
// (the set would still be in use), and deleting it in the guard part alone is
// exactly that case.
func joinedPairBatch(generation uint32, forwarding domain.LinuxRoutedProgram, forwardingComment string,
	prerouting domain.LinuxRoutedProgram, preroutingComment string,
) ([]netlink.Message, error) {
	stale := forwarding.StaleAddressSets
	forwarding.StaleAddressSets = nil
	guard, err := routedBatchWithComment(generation, forwarding, installForwarding, forwardingComment)
	if err != nil {
		return nil, err
	}
	classifier, err := routedBatchWithComment(generation, prerouting, installPrerouting, preroutingComment)
	if err != nil {
		return nil, err
	}
	batch := append(guard[:len(guard)-1], classifier[1:len(classifier)-1]...)
	owned := make(map[string]bool, len(forwarding.AddressSets))
	for _, set := range forwarding.AddressSets {
		owned[set.Name] = true
	}
	for _, name := range stale {
		if owned[name] || !compiler.ValidRoutedAddressSetName(name) {
			continue
		}
		message, err := deleteRoutedAddressSet(forwarding.Forwarding.Table, name)
		if err != nil {
			return nil, err
		}
		batch = append(batch, message)
	}
	return append(batch, classifier[len(classifier)-1]), nil
}

// stageNewAddressSets installs, in a transaction of their own, the owned sets
// that the program references and the kernel does not yet hold. Nothing refers
// to them yet, so the step is invisible to packets; the later rule replacement
// then only references sets that are already active. Creating a set and the
// rules that use it in one transaction leaves a window on a busy node in which
// the new rules see the new set empty (measured on the replica as packets
// falling through to the default class). It returns the generation after the
// additive commit, which the replacement batch must compare against.
func stageNewAddressSets(ctx context.Context, conn *netlink.Conn, nftPath string, program domain.LinuxRoutedProgram, generation uint32) (uint32, error) {
	if len(program.AddressSets) == 0 {
		return generation, nil
	}
	table := program.Forwarding.Table
	raw, err := runNFT(ctx, nftPath, nil, "-j", "--", "list", "sets", "inet")
	if err != nil {
		return 0, err
	}
	var listed struct {
		Nftables []struct {
			Set *struct {
				Table string `json:"table"`
				Name  string `json:"name"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &listed) != nil {
		return 0, ErrRoutedProgram
	}
	present := map[string]bool{}
	for _, entry := range listed.Nftables {
		if entry.Set != nil && entry.Set.Table == table {
			present[entry.Set.Name] = true
		}
	}
	gen := nftAttributes()
	gen.Uint32(unix.NFNL_BATCH_GENID, generation)
	boundary, err := gen.Encode()
	if err != nil {
		return 0, ErrInvalidProgram
	}
	batch := []netlink.Message{batchBoundary(unix.NFNL_MSG_BATCH_BEGIN, boundary)}
	for i, set := range program.AddressSets {
		if present[set.Name] {
			continue
		}
		messages, err := encodeRoutedAddressSet(table, set, uint32(i+1))
		if err != nil {
			return 0, err
		}
		batch = append(batch, messages...)
	}
	if len(batch) == 1 {
		return generation, nil
	}
	if err := sendBatch(conn, append(batch, batchBoundary(unix.NFNL_MSG_BATCH_END, nil))); err != nil {
		return 0, err
	}
	return readGeneration(conn)
}
