//go:build linux

package openwrt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const mosDNSObservationTTL = 30 * time.Second

// ObserveMosDNSAddressSets reads the complete batch from the installed fw4
// table. The node agent supplies its current observation sequence. A failed
// set read yields no observations. Set presence alone does not prove that the
// running resolver is writing into those sets.
func ObserveMosDNSAddressSets(ctx context.Context, plan MosDNSPlan, sequence uint64) ([]domain.DNSAddressSet, error) {
	if len(plan.fragment) == 0 || sequence == 0 {
		return nil, ErrMosDNSBinding
	}
	out := make([]domain.DNSAddressSet, 0, len(plan.sets))
	for _, set := range plan.sets {
		// Start timestamps before the dump so rounded-down expiry never extends
		// past the remaining lifetime measured by nftables.
		observedAt := time.Now().UTC()
		raw, err := nativeQuery(ctx, "/usr/sbin/nft", "-j", "-n", "list", "set", "inet", mosDNSNativeTable, set.Name)
		if err != nil {
			return nil, errors.Join(ErrMosDNSBinding, err)
		}
		snapshot, err := readMosDNSSet(raw, set, plan.fixedTimeout, sequence, observedAt)
		if err != nil {
			return nil, err
		}
		out = append(out, snapshot)
	}
	if len(out) != 0 && !time.Now().Before(out[0].FreshUntil) {
		return nil, fmt.Errorf("%w: native DNS batch was not read within the observation window", ErrMosDNSBinding)
	}
	return out, nil
}

type mosDNSNFTSet struct {
	Family  string   `json:"family"`
	Name    string   `json:"name"`
	Table   string   `json:"table"`
	Type    string   `json:"type"`
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Timeout int64    `json:"timeout"`
	Size    int      `json:"size"`
	Count   *int     `json:"count"`
	Elem    []struct {
		Elem struct {
			Address string `json:"val"`
			Expires *int64 `json:"expires"`
			Timeout *int64 `json:"timeout"`
		} `json:"elem"`
	} `json:"elem"`
}

func readMosDNSSet(raw []byte, expected MosDNSSet, timeout time.Duration, sequence uint64, observedAt time.Time) (domain.DNSAddressSet, error) {
	var snapshot domain.DNSAddressSet
	var dump struct {
		NFTables []struct {
			Meta json.RawMessage `json:"metainfo"`
			Set  *mosDNSNFTSet   `json:"set"`
		} `json:"nftables"`
	}
	if len(raw) == 0 || len(raw) > observationLimit || json.Unmarshal(raw, &dump) != nil || len(dump.NFTables) != 2 ||
		len(dump.NFTables[0].Meta) == 0 || dump.NFTables[0].Set != nil || len(dump.NFTables[1].Meta) != 0 || dump.NFTables[1].Set == nil {
		return snapshot, fmt.Errorf("%w: incomplete native DNS set dump", ErrMosDNSBinding)
	}
	set := dump.NFTables[1].Set
	if set.Family != "inet" || set.Name != expected.Name || set.Table != mosDNSNativeTable || set.Type != expected.addressType() ||
		set.Comment != expected.comment() || set.Size != mosDNSSetCapacity || set.Timeout != int64(timeout/time.Second) ||
		len(set.Flags) != 1 || set.Flags[0] != "timeout" || len(set.Elem) > mosDNSSetCapacity || set.Count != nil && *set.Count != len(set.Elem) {
		return snapshot, fmt.Errorf("%w: native DNS set identity or expiry differs from the prepared declaration", ErrMosDNSBinding)
	}
	members := make([]domain.DNSAddressMember, 0, len(set.Elem))
	for _, item := range set.Elem {
		addr, err := netip.ParseAddr(item.Elem.Address)
		if err != nil || item.Elem.Expires == nil || *item.Elem.Expires < 0 || *item.Elem.Expires > set.Timeout ||
			item.Elem.Timeout != nil && *item.Elem.Timeout != set.Timeout {
			return snapshot, fmt.Errorf("%w: native DNS member has no valid fixed expiry", ErrMosDNSBinding)
		}
		// nftables JSON rounds down to whole seconds. At zero there is no
		// provable remaining lifetime for a diagnosis.
		if *item.Elem.Expires > 0 {
			members = append(members, domain.DNSAddressMember{Address: addr, ExpiresAt: observedAt.Add(time.Duration(*item.Elem.Expires) * time.Second)})
		}
	}
	snapshot = domain.DNSAddressSet{Key: expected.Key, Expiry: domain.DNSExpiryFixed, Sequence: sequence, Complete: true,
		Snapshot:   domain.PathSnapshotRef{SourceID: expected.Name, Version: strconv.FormatUint(sequence, 10), Digest: observationDigest(raw)},
		ObservedAt: observedAt, FreshUntil: observedAt.Add(mosDNSObservationTTL), Members: members}
	return compiler.AcceptNativeDNSAddressSet(expected.Key, nil, snapshot)
}
