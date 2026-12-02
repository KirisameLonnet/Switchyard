//go:build linux

package linuxnft

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strconv"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const linuxDNSObservationLifetime = 30 * time.Second

// Named address-set datatypes, byte order and comments are userspace values
// carried in nf_tables attributes (nftables datatype.h / libnftnl udata.h).
const (
	nftTypeIPv4         = 7
	nftTypeIPv6         = 8
	nftByteOrderNetwork = 2
	nftSetKeyByteOrder  = 0
	nftSetComment       = 7
)

type linuxDNSNFTSet struct {
	Family  string   `json:"family"`
	Name    string   `json:"name"`
	Table   string   `json:"table"`
	Type    string   `json:"type"`
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Timeout int64    `json:"timeout"`
	Size    int      `json:"size"`
	Count   *int     `json:"count"`
	Handle  uint64   `json:"handle"`
	Elem    []struct {
		Elem struct {
			Address string `json:"val"`
			Expires *int64 `json:"expires"`
			Timeout *int64 `json:"timeout"`
		} `json:"elem"`
	} `json:"elem"`
}

func verifyLinuxDNSAttachment(ctx context.Context, profile LinuxDNSProfile) error {
	_, err := readLinuxDNSAttachment(ctx, profile)
	return err
}

func readLinuxDNSAttachment(ctx context.Context, profile LinuxDNSProfile) ([]byte, error) {
	rules, err := runNFT(ctx, profile.NFTPath, nil, "-j", "-t", "-a", "--", "list", "table", "inet", profile.Table)
	if err != nil {
		return nil, err
	}
	if err := checkChainAttachment(rules, profile.blockLease(), profile.NFTVersion, "prerouting"); err != nil {
		return nil, err
	}
	return rules, nil
}

func readLinuxDNSNFTSet(ctx context.Context, profile LinuxDNSProfile, set LinuxDNSSet, timeout time.Duration) (linuxDNSNFTSet, string, error) {
	var empty linuxDNSNFTSet
	raw, err := runNFT(ctx, profile.NFTPath, nil, "-j", "-a", "-n", "--", "list", "set", "inet", profile.Table, set.Name)
	if err != nil {
		return empty, "", err
	}
	var dump struct {
		NFTables []struct {
			Meta json.RawMessage `json:"metainfo"`
			Set  *linuxDNSNFTSet `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &dump) != nil || len(dump.NFTables) != 2 || len(dump.NFTables[0].Meta) == 0 ||
		dump.NFTables[0].Set != nil || len(dump.NFTables[1].Meta) != 0 || dump.NFTables[1].Set == nil {
		return empty, "", ErrLinuxDNSConflict
	}
	native := *dump.NFTables[1].Set
	if native.Family != "inet" || native.Name != set.Name || native.Table != profile.Table || native.Type != set.addressType() ||
		native.Comment != set.Comment || native.Size != linuxDNSCapacity || native.Timeout != int64(timeout/time.Second) ||
		len(native.Flags) != 1 || native.Flags[0] != "timeout" || native.Handle == 0 || len(native.Elem) > linuxDNSCapacity ||
		native.Count != nil && *native.Count != len(native.Elem) {
		return empty, "", ErrLinuxDNSConflict
	}
	return native, linuxDNSDigest(raw), nil
}

func observeLinuxDNSSets(ctx context.Context, profile LinuxDNSProfile, plan LinuxDNSPlan, sequence uint64) ([]domain.DNSAddressSet, error) {
	var result []domain.DNSAddressSet
	for _, expected := range plan.sets {
		if expected.Key.Group.GroupID == "" {
			continue
		}
		// Kernel JSON rounds down to seconds. Taking the timestamp first
		// avoids adding read time to the reported element lifetime.
		stamp := time.Now().UTC()
		set, digest, err := readLinuxDNSNFTSet(ctx, profile, expected, plan.timeout)
		if err != nil {
			return nil, err
		}
		members := make([]domain.DNSAddressMember, 0, len(set.Elem))
		for _, element := range set.Elem {
			member := element.Elem
			address, err := netip.ParseAddr(member.Address)
			if err != nil || member.Expires == nil || *member.Expires < 0 || *member.Expires > set.Timeout ||
				member.Timeout != nil && *member.Timeout != set.Timeout {
				return nil, ErrLinuxDNSConflict
			}
			if *member.Expires > 0 {
				members = append(members, domain.DNSAddressMember{Address: address, ExpiresAt: stamp.Add(time.Duration(*member.Expires) * time.Second)})
			}
		}
		incoming := domain.DNSAddressSet{Key: expected.Key, Expiry: domain.DNSExpiryFixed, Sequence: sequence,
			Complete: true, ObservedAt: stamp, FreshUntil: stamp.Add(linuxDNSObservationLifetime), Members: members,
			Snapshot: domain.PathSnapshotRef{SourceID: expected.Name, Version: strconv.FormatUint(sequence, 10), Digest: digest}}
		value, err := compiler.AcceptNativeDNSAddressSet(expected.Key, nil, incoming)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, nil
}

func changeLinuxDNSSets(ctx context.Context, profile LinuxDNSProfile, plan LinuxDNSPlan, remove bool) error {
	if len(plan.sets) == 0 {
		return nil
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	generation, err := readGeneration(conn)
	if err != nil {
		return err
	}
	lease, err := readLinuxDNSAttachment(ctx, profile)
	if err != nil {
		return err
	}
	if remove {
		var inventory struct {
			NFTables []struct {
				Set *linuxDNSNFTSet `json:"set"`
			} `json:"nftables"`
		}
		if json.Unmarshal(lease, &inventory) != nil {
			return ErrLinuxDNSConflict
		}
		owned := map[string]bool{}
		for _, set := range plan.sets {
			owned[set.Name] = true
		}
		count := 0
		for _, object := range inventory.NFTables {
			if object.Set != nil && owned[object.Set.Name] {
				count++
			}
		}
		if count == 0 {
			return nil
		}
		if count != len(plan.sets) {
			return ErrLinuxDNSConflict
		}
	}
	gen := nftAttributes()
	gen.Uint32(unix.NFNL_BATCH_GENID, generation)
	boundary, err := gen.Encode()
	if err != nil {
		return err
	}
	batch := []netlink.Message{batchBoundary(unix.NFNL_MSG_BATCH_BEGIN, boundary)}
	for i, set := range plan.sets {
		attrs := nftAttributes()
		attrs.String(unix.NFTA_SET_TABLE, profile.Table)
		attrs.String(unix.NFTA_SET_NAME, set.Name)
		kind, flags := uint8(unix.NFT_MSG_DELSET), netlink.Request|netlink.Acknowledge
		if remove {
			if _, _, err := readLinuxDNSNFTSet(ctx, profile, set, plan.timeout); err != nil {
				return err
			}
		} else {
			kind, flags = unix.NFT_MSG_NEWSET, flags|netlink.Create|netlink.Excl
			addLinuxDNSSetAttributes(attrs, set, plan.timeout, uint32(i+1))
		}
		encoded, err := attrs.Encode()
		if err != nil {
			return err
		}
		batch = append(batch, nftMessage(kind, flags, encoded))
	}
	batch = append(batch, batchBoundary(unix.NFNL_MSG_BATCH_END, nil))
	return sendBatch(conn, batch)
}

func addLinuxDNSSetAttributes(attrs *netlink.AttributeEncoder, set LinuxDNSSet, timeout time.Duration, id uint32) {
	keyType, width := uint32(nftTypeIPv4), uint32(4)
	if set.Key.Family == domain.PathIPv6 {
		keyType, width = nftTypeIPv6, 16
	}
	attrs.Uint32(unix.NFTA_SET_FLAGS, unix.NFT_SET_TIMEOUT)
	attrs.Uint32(unix.NFTA_SET_KEY_TYPE, keyType)
	attrs.Uint32(unix.NFTA_SET_KEY_LEN, width)
	attrs.Uint32(unix.NFTA_SET_ID, id)
	attrs.Nested(unix.NFTA_SET_DESC, func(desc *netlink.AttributeEncoder) error {
		desc.Uint32(unix.NFTA_SET_DESC_SIZE, linuxDNSCapacity)
		return nil
	})
	attrs.Uint64(unix.NFTA_SET_TIMEOUT, uint64(timeout/time.Millisecond))
	userdata := binary.NativeEndian.AppendUint32([]byte{nftSetKeyByteOrder, 4}, nftByteOrderNetwork)
	userdata = append(userdata, nftSetComment, byte(len(set.Comment)+1))
	userdata = append(userdata, set.Comment...)
	attrs.Bytes(unix.NFTA_SET_USERDATA, append(userdata, 0))
}
