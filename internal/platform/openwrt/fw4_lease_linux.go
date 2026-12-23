//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const fw4LeaseDirectory = "/etc/switchyard/fw4.d"
const maxFW4Fragment = compiler.MaxOpenWrtFW4Fragment

var ErrFW4Lease = errors.New("OpenWrt fw4 lease declaration, ownership or active forward order could not be verified")
var ErrFW4FlowOffload = errors.New("unsupported-capability: OpenWrt forwarding offload can bypass the managed fw4 chain")

type FW4ForwardObservation struct {
	SchemaVersion     string           `json:"schemaVersion"`
	LeaseID           string           `json:"leaseId"`
	Chain             string           `json:"chain"`
	Network           NetworkInterface `json:"network"`
	Native            Observation      `json:"native"`
	DefinitionsDigest string           `json:"definitionsSha256"`
	JumpDigest        string           `json:"forwardJumpSha256"`
	ActiveChainDigest string           `json:"activeChainSha256"`
}

// ObserveFW4ForwardLease checks the operator's dedicated native includes and
// the first active jump while both the native state and files are stable.
func ObserveFW4ForwardLease(ctx context.Context, lease domain.OpenWrtForwardLease) (FW4ForwardObservation, error) {
	var empty FW4ForwardObservation
	if ctx == nil || !lease.Valid() {
		return empty, ErrFW4Lease
	}
	if _, err := os.Lstat("/etc/openwrt_release"); err != nil {
		return empty, ErrPlatform
	}
	first, err := readFW4ForwardLease(ctx, lease)
	if err != nil {
		return empty, err
	}
	second, err := readFW4ForwardLease(ctx, lease)
	if err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(first, second) {
		return empty, ErrObservationRace
	}
	return second, nil
}

func readFW4ForwardLease(ctx context.Context, lease domain.OpenWrtForwardLease) (FW4ForwardObservation, error) {
	var empty FW4ForwardObservation
	native, err := readObservation(ctx)
	if err != nil {
		return empty, err
	}
	network := availableLeaseInterface(native, lease.NetworkInterface)
	if network.L3Device == "" {
		return empty, ErrFW4Lease
	}
	if err := checkFW4Offload(ctx); err != nil {
		return empty, err
	}
	base := "swy_" + lease.LeaseID
	definition, jump := base+"_defs", base+"_forward"
	declarations, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"firewall","type":"include"}`)
	if err != nil || !validFW4Includes(declarations, definition, jump) {
		return empty, ErrFW4Lease
	}
	digests, err := readFW4Fragments(definition, jump, base, "switchyard:"+lease.LeaseID+":forward")
	if err != nil {
		return empty, err
	}
	printed, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(printed) != native.FW4GeneratedDigest || !validGeneratedFW4Includes(string(printed), definition, jump) {
		return empty, ErrFW4Lease
	}
	active, err := nativeQuery(ctx, "/usr/sbin/nft", "--stateless", "-j", "list", "chain", "inet", "fw4", "forward")
	if err != nil || !startsWithFW4Jump(active, base, "switchyard:"+lease.LeaseID+":forward") {
		return empty, ErrFW4Lease
	}
	chain, err := readActiveFW4Chain(ctx, base)
	if err != nil || !validFW4ManagedChain(chain, base) {
		return empty, ErrFW4Lease
	}
	return FW4ForwardObservation{SchemaVersion: "switchyard.openwrt-fw4-forward-lease.v1", LeaseID: lease.LeaseID, Chain: base,
		Network: network, Native: native, DefinitionsDigest: digests[0], JumpDigest: digests[1], ActiveChainDigest: observationDigest(chain)}, nil
}

func checkFW4Offload(ctx context.Context) error {
	defaults, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"firewall","type":"defaults"}`)
	var declared struct {
		Values map[string]struct {
			Software string `json:"flow_offloading"`
			Hardware string `json:"flow_offloading_hw"`
		} `json:"values"`
	}
	if err != nil || json.Unmarshal(defaults, &declared) != nil || len(declared.Values) != 1 {
		return ErrFW4Lease
	}
	for _, item := range declared.Values {
		if item.Software != "" && item.Software != "0" || item.Hardware != "" && item.Hardware != "0" {
			return ErrFW4FlowOffload
		}
	}
	active, err := nativeQuery(ctx, "/usr/sbin/nft", "--stateless", "-j", "list", "ruleset")
	var ruleset struct {
		Entries []map[string]json.RawMessage `json:"nftables"`
	}
	if err != nil || json.Unmarshal(active, &ruleset) != nil || len(ruleset.Entries) < 2 {
		return ErrFW4Lease
	}
	for _, entry := range ruleset.Entries {
		if _, found := entry["flowtable"]; found {
			return ErrFW4FlowOffload
		}
	}
	return nil
}

func validFW4Includes(raw []byte, definition, jump string) bool {
	var reply struct {
		Values map[string]json.RawMessage `json:"values"`
	}
	if json.Unmarshal(raw, &reply) != nil || len(reply.Values) > 4096 {
		return false
	}
	definitionPath := fw4LeaseDirectory + "/" + definition + ".nft"
	jumpPath := fw4LeaseDirectory + "/" + jump + ".nft"
	for name, raw := range reply.Values {
		var item struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(raw, &item) != nil || item.Path == definitionPath && name != definition || item.Path == jumpPath && name != jump {
			return false
		}
	}
	return validFW4Include(reply.Values[definition], definition, definitionPath, "table-pre", "") &&
		validFW4Include(reply.Values[jump], jump, jumpPath, "chain-pre", "forward")
}

func validFW4Include(raw []byte, section, path, position, chain string) bool {
	var row struct {
		Anonymous   *bool  `json:".anonymous"`
		Index       *int   `json:".index"`
		Name        string `json:".name"`
		SectionType string `json:".type"`
		Type        string `json:"type"`
		Path        string `json:"path"`
		Position    string `json:"position"`
		Chain       string `json:"chain"`
		Enabled     string `json:"enabled"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(&row) == nil && row.Anonymous != nil && !*row.Anonymous && row.Index != nil && *row.Index >= 0 &&
		row.Name == section && row.SectionType == "include" && row.Type == "nftables" && row.Path == path &&
		row.Position == position && row.Chain == chain && (row.Enabled == "" || row.Enabled == "1")
}

func validGeneratedFW4Includes(generated, definition, jump string) bool {
	anchor := `include "` + fw4LeaseDirectory + "/" + jump + `.nft"`
	definitions := `include "` + fw4LeaseDirectory + "/" + definition + `.nft"`
	if strings.Count(generated, anchor) != 1 || strings.Count(generated, definitions) != 1 ||
		!strings.Contains(generated, "\n\t"+definitions+"\n") {
		return false
	}
	_, forward, found := strings.Cut(generated, "\n\tchain forward {\n")
	body, _, closed := strings.Cut(forward, "\n\t}")
	return found && closed && strings.Contains(body, "\n\t\t"+anchor+"\n")
}

type fw4ChainDump struct {
	Entries []struct {
		Chain *struct {
			Family, Table, Name, Type, Hook string
			Priority                        *int `json:"prio"`
		} `json:"chain"`
		Rule *struct {
			Family, Table, Chain, Comment string
			Expr                          []json.RawMessage
		} `json:"rule"`
	} `json:"nftables"`
}

func startsWithFW4Jump(raw []byte, target, comment string) bool {
	return startsWithFW4HookJump(raw, "forward", "forward", 0, target, comment)
}

func startsWithFW4HookJump(raw []byte, name, hook string, priority int, target, comment string) bool {
	var dump fw4ChainDump
	if json.Unmarshal(raw, &dump) != nil || len(dump.Entries) < 3 {
		return false
	}
	chain, rule := dump.Entries[1].Chain, dump.Entries[2].Rule
	if chain == nil || chain.Family != "inet" || chain.Table != "fw4" || chain.Name != name ||
		chain.Type != "filter" || chain.Hook != hook || chain.Priority == nil || *chain.Priority != priority ||
		rule == nil || rule.Family != "inet" || rule.Table != "fw4" || rule.Chain != name || rule.Comment != comment || len(rule.Expr) != 1 {
		return false
	}
	var expr struct {
		Jump struct{ Target string }
	}
	decoder := json.NewDecoder(bytes.NewReader(rule.Expr[0]))
	decoder.DisallowUnknownFields()
	return decoder.Decode(&expr) == nil && expr.Jump.Target == target
}

func validFW4ManagedChain(raw []byte, name string) bool {
	var dump fw4ChainDump
	if json.Unmarshal(raw, &dump) != nil || len(dump.Entries) < 2 {
		return false
	}
	chain := dump.Entries[1].Chain
	return chain != nil && chain.Family == "inet" && chain.Table == "fw4" && chain.Name == name && chain.Hook == "" && chain.Priority == nil
}

func readFW4Fragments(definition, jump, chain, comment string) ([2]string, error) {
	var digests [2]string
	fragments, err := openFW4FragmentDirectory()
	if err != nil {
		return digests, err
	}
	defer fragments.Close()
	for i, name := range []string{definition, jump} {
		raw, _, err := readFW4Fragment(int(fragments.Fd()), name+".nft")
		if err != nil || i == 1 && strings.TrimSpace(string(raw)) != `jump `+chain+` comment "`+comment+`"` {
			return digests, ErrFW4Lease
		}
		digests[i] = observationDigest(raw)
	}
	return digests, nil
}

func openFW4Owned(dir int, name string, fileType uint32) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	if fileType == unix.S_IFDIR {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(dir, name, flags, 0)
	if err != nil {
		return nil, ErrFW4Lease
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != fileType || stat.Uid != 0 || stat.Mode&0022 != 0 ||
		fileType == unix.S_IFREG && stat.Nlink != 1 {
		unix.Close(fd)
		return nil, ErrFW4Lease
	}
	return os.NewFile(uintptr(fd), name), nil
}

func availableLeaseInterface(native Observation, section string) NetworkInterface {
	for _, iface := range native.Interfaces {
		if iface.Section == section && iface.L3Device != "" && iface.Up && iface.Available && !iface.Pending && !iface.Dynamic {
			return iface
		}
	}
	return NetworkInterface{}
}
