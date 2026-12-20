//go:build linux

package linuxnft

import (
	"net/netip"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

// encodeRoutedAddressSet creates one interval set with its complete member
// list. NewSet is an upsert: the set name is derived from the member content,
// so re-running the same program never merges anything into a set another
// program still reads.
func encodeRoutedAddressSet(table string, set domain.LinuxRoutedAddressSet, id uint32) ([]netlink.Message, error) {
	if len(set.Prefixes) == 0 || !validName(set.Name, 64) || id == 0 {
		return nil, ErrRoutedProgram
	}
	keyType, width := uint32(nftTypeIPv4), uint32(4)
	if set.Family() == domain.PathIPv6 {
		keyType, width = nftTypeIPv6, 16
	}
	definition := nftAttributes()
	definition.String(unix.NFTA_SET_TABLE, table)
	definition.String(unix.NFTA_SET_NAME, set.Name)
	definition.Uint32(unix.NFTA_SET_FLAGS, unix.NFT_SET_INTERVAL)
	definition.Uint32(unix.NFTA_SET_KEY_TYPE, keyType)
	definition.Uint32(unix.NFTA_SET_KEY_LEN, width)
	// The batch must refer to this set by id until it commits; a name
	// reference only resolves against an already installed set.
	definition.Uint32(unix.NFTA_SET_ID, id)
	raw, err := definition.Encode()
	if err != nil {
		return nil, ErrRoutedProgram
	}
	messages := []netlink.Message{nftMessage(unix.NFT_MSG_NEWSET, netlink.Request|netlink.Acknowledge|netlink.Create, raw)}

	// Coalesce adjacent canonical prefixes into contiguous half-open intervals
	// so netlink never emits colliding start and INTERVAL_END keys on a shared
	// boundary (for example 11.2.0.0/15 followed by 11.4.0.0/14).
	intervals := mergeSetPrefixIntervals(set.Prefixes)
	// A single netlink message is capped near 32 KiB. Members are split into
	// several set-element messages inside the same batch, so the kernel still
	// installs the complete set or nothing.
	for first := 0; first < len(intervals); first += maxSetElementsPerMessage {
		last := min(first+maxSetElementsPerMessage, len(intervals))
		chunk := intervals[first:last]
		encoded, err := encodeRoutedSetElements(table, set.Name, chunk)
		if err != nil {
			return nil, ErrRoutedProgram
		}
		messages = append(messages, nftMessage(unix.NFT_MSG_NEWSETELEM, netlink.Request|netlink.Acknowledge, encoded))
	}
	return messages, nil
}

// maxSetElementsPerMessage keeps one set-element message well under the
// netlink message limit after nesting overhead.
const maxSetElementsPerMessage = 512

func mergeSetPrefixIntervals(prefixes []netip.Prefix) []domain.LinuxAddressInterval {
	if len(prefixes) == 0 {
		return nil
	}
	merged := make([]domain.LinuxAddressInterval, 0, len(prefixes))
	for _, prefix := range prefixes {
		canonical := prefix.Masked()
		span := domain.LinuxAddressInterval{First: canonical.Addr(), Last: domain.LastPrefixAddress(canonical)}
		if len(merged) > 0 {
			prev := &merged[len(merged)-1]
			next := prev.Last.Next()
			if next.IsValid() && span.First.Compare(next) <= 0 {
				if span.Last.Compare(prev.Last) > 0 {
					prev.Last = span.Last
				}
				continue
			}
		}
		merged = append(merged, span)
	}
	return merged
}

func encodeRoutedSetElements(table, name string, intervals []domain.LinuxAddressInterval) ([]byte, error) {
	elements := nftAttributes()
	elements.String(unix.NFTA_SET_ELEM_LIST_TABLE, table)
	elements.String(unix.NFTA_SET_ELEM_LIST_SET, name)
	elements.Nested(unix.NFTA_SET_ELEM_LIST_ELEMENTS, func(list *netlink.AttributeEncoder) error {
		for _, interval := range intervals {
			appendIntervalElement(list, interval.First, 0)
			// An interval needs an explicit exclusive end marker. The very
			// last address of a family has no representable successor; the
			// start key alone then covers through the family maximum.
			if next := interval.Last.Next(); next.IsValid() {
				appendIntervalElement(list, next, unix.NFT_SET_ELEM_INTERVAL_END)
			}
		}
		return nil
	})
	return elements.Encode()
}

// appendIntervalElement encodes one set member key. A non-zero flags value
// marks an exclusive interval end.
func appendIntervalElement(list *netlink.AttributeEncoder, address netip.Addr, flags uint32) {
	list.Nested(unix.NFTA_LIST_ELEM, func(element *netlink.AttributeEncoder) error {
		if flags != 0 {
			element.Uint32(unix.NFTA_SET_ELEM_FLAGS, flags)
		}
		element.Nested(unix.NFTA_SET_ELEM_KEY, func(key *netlink.AttributeEncoder) error {
			key.Bytes(unix.NFTA_DATA_VALUE, address.AsSlice())
			return nil
		})
		return nil
	})
}

// deleteRoutedAddressSet removes one owned set. A set another installed rule
// still references cannot be removed; the kernel rejects the message and the
// whole batch aborts.
func deleteRoutedAddressSet(table, name string) (netlink.Message, error) {
	if !validName(name, 64) {
		return netlink.Message{}, ErrRoutedProgram
	}
	attributes := nftAttributes()
	attributes.String(unix.NFTA_SET_TABLE, table)
	attributes.String(unix.NFTA_SET_NAME, name)
	raw, err := attributes.Encode()
	if err != nil {
		return netlink.Message{}, ErrRoutedProgram
	}
	return nftMessage(unix.NFT_MSG_DELSET, netlink.Request|netlink.Acknowledge, raw), nil
}

// compareRoutedAddressSet matches the destination address already held in
// reg 1 against one interval set. The kernel resolves a lookup by name plus
// the id assigned in the same batch; with no batch id the set must already be
// installed under that name.
func compareRoutedAddressSet(list *netlink.AttributeEncoder, name string, id uint32) {
	addExpression(list, "lookup", func(args *netlink.AttributeEncoder) error {
		args.Uint32(unix.NFTA_LOOKUP_SREG, unix.NFT_REG_1)
		args.String(unix.NFTA_LOOKUP_SET, name)
		if id != 0 {
			args.Uint32(unix.NFTA_LOOKUP_SET_ID, id)
		}
		return nil
	})
}
