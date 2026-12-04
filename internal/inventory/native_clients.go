package inventory

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"switchyard/internal/domain"
)

var ErrClientEvidence = errors.New("native client evidence is incomplete or inconsistent")

type ClientEvidence struct {
	Interface string
	Address   string
	MAC       string
	Hostname  string
	Source    string
}
type ClientCandidate struct {
	Interface string                 `json:"interface"`
	Client    domain.InventoryClient `json:"client"`
}

// MergeClientEvidence joins observations only within one explicitly selected
// interface. DHCP names are attributes, never identity or authorization.
func MergeClientEvidence(selected []string, neighbors, leases []ClientEvidence, wgAllowed, wgHandshakes []byte, now time.Time) ([]ClientCandidate, error) {
	interfaces := map[string]bool{}
	for _, name := range selected {
		if name == "" || interfaces[name] {
			return nil, ErrClientEvidence
		}
		interfaces[name] = true
	}
	rows := map[string]*ClientCandidate{}
	owners := map[string]map[string]bool{}
	for _, evidence := range append(append([]ClientEvidence{}, neighbors...), leases...) {
		if !interfaces[evidence.Interface] {
			continue
		}
		ip, err := netip.ParseAddr(evidence.Address)
		switch evidence.Source {
		case "neighbor-v4", "dhcp-v4":
			if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
				return nil, ErrClientEvidence
			}
		case "neighbor-v6":
			if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() {
				return nil, ErrClientEvidence
			}
		default:
			return nil, ErrClientEvidence
		}
		mac, err := net.ParseMAC(evidence.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 {
			return nil, ErrClientEvidence
		}
		local := mac.String()
		key := evidence.Interface + "/" + local
		row := rows[key]
		if row == nil {
			row = &ClientCandidate{Interface: evidence.Interface, Client: domain.InventoryClient{Kind: "lan", LocalKey: local, NativeName: evidence.Hostname, Addresses: []string{}, Sources: []string{}, Visibility: domain.SubjectIndividual, State: "observed"}}
			rows[key] = row
		}
		if evidence.Hostname != "" && evidence.Hostname != "*" {
			row.Client.NativeName = evidence.Hostname
		}
		row.Client.Addresses = appendUnique(row.Client.Addresses, netip.PrefixFrom(ip, ip.BitLen()).String())
		row.Client.Sources = appendUnique(row.Client.Sources, evidence.Source)
		addressKey := evidence.Interface + "/" + ip.String()
		if owners[addressKey] == nil {
			owners[addressKey] = map[string]bool{}
		}
		owners[addressKey][key] = true
	}
	for _, matches := range owners {
		if len(matches) > 1 {
			for key := range matches {
				rows[key].Client.State = "conflict"
				rows[key].Client.Visibility = domain.SubjectVisibilityUnknown
			}
		}
	}
	handshakes := map[string]int64{}
	for _, line := range strings.Split(strings.TrimSpace(string(wgHandshakes)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, ErrClientEvidence
		}
		if !interfaces[f[0]] {
			continue
		}
		stamp, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || stamp < 0 {
			return nil, ErrClientEvidence
		}
		handshakes[f[0]+"/"+f[1]] = stamp
	}
	for _, line := range strings.Split(strings.TrimSpace(string(wgAllowed)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			return nil, ErrClientEvidence
		}
		if !interfaces[f[0]] {
			continue
		}
		public, err := base64.StdEncoding.Strict().DecodeString(f[1])
		if err != nil || len(public) != 32 {
			return nil, ErrClientEvidence
		}
		prefixes, err := parseWireGuardAllowedIPs(f[2:])
		if err != nil {
			return nil, ErrClientEvidence
		}
		if len(prefixes) == 0 {
			continue
		}
		row := ClientCandidate{Interface: f[0], Client: domain.InventoryClient{Kind: "wireguard", LocalKey: f[1], Addresses: []string{}, Sources: []string{"wireguard-allowed-ips"}, Visibility: domain.SubjectIndividual, State: "configured"}}
		for _, p := range prefixes {
			row.Client.Addresses = appendUnique(row.Client.Addresses, p.String())
			if p.Bits() != p.Addr().BitLen() {
				row.Client.Visibility = domain.SubjectAggregate
			}
		}
		if stamp := handshakes[f[0]+"/"+f[1]]; stamp > 0 && !time.Unix(stamp, 0).After(now.Add(2*time.Second)) && now.Sub(time.Unix(stamp, 0)) <= domain.InventoryWireGuardHandshakeLifetime {
			row.Client.Sources = append(row.Client.Sources, "wireguard-handshake")
			row.Client.State = "recent-handshake"
		}
		key := f[0] + "/wg/" + f[1]
		if rows[key] != nil {
			return nil, ErrClientEvidence
		}
		rows[key] = &row
	}
	result := make([]ClientCandidate, 0, len(rows))
	for _, row := range rows {
		sort.Strings(row.Client.Addresses)
		sort.Strings(row.Client.Sources)
		result = append(result, *row)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		return a.Interface+"/"+a.Client.Kind+"/"+a.Client.LocalKey < b.Interface+"/"+b.Client.Kind+"/"+b.Client.LocalKey
	})
	if len(result) > 4096 {
		return nil, ErrClientEvidence
	}
	return result, nil
}
func appendUnique(values []string, value string) []string {
	for _, v := range values {
		if v == value {
			return values
		}
	}
	return append(values, value)
}

func ParseLinuxClientARP(raw []byte) ([]ClientEvidence, error) {
	rows := []ClientEvidence{}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(scanner.Text())
		if len(f) != 6 {
			return nil, ErrClientEvidence
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil {
			return nil, ErrClientEvidence
		}
		if flags&2 == 0 {
			continue
		}
		rows = append(rows, ClientEvidence{Interface: f[5], Address: f[0], MAC: f[3], Source: "neighbor-v4"})
	}
	if scanner.Err() != nil || first {
		return nil, ErrClientEvidence
	}
	return rows, nil
}

// ParseLinuxClientNDP projects observed unicast peers from ip -6 -j neigh.
// scopedDevice supplies the interface only when an interface-filtered query
// omits dev. A full neighbor dump must provide dev on every accepted row.
// Link-local, proxy and static entries do not establish an observed client.
func ParseLinuxClientNDP(raw []byte, scopedDevice string) ([]ClientEvidence, error) {
	var neighbors []struct {
		Destination string          `json:"dst"`
		Interface   json.RawMessage `json:"dev"`
		MAC         string          `json:"lladdr"`
		State       []string        `json:"state"`
		Proxy       bool            `json:"proxy"`
	}
	if json.Unmarshal(raw, &neighbors) != nil || neighbors == nil {
		return nil, ErrClientEvidence
	}
	var rows []ClientEvidence
	for _, neighbor := range neighbors {
		device := scopedDevice
		if neighbor.Interface != nil {
			device = ""
			if json.Unmarshal(neighbor.Interface, &device) != nil {
				return nil, ErrClientEvidence
			}
		}
		if neighbor.Proxy || len(neighbor.State) != 1 {
			continue
		}
		switch neighbor.State[0] {
		case "REACHABLE", "STALE", "DELAY", "PROBE":
		default:
			continue
		}
		addr, err := netip.ParseAddr(neighbor.Destination)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			continue
		}
		mac, err := net.ParseMAC(neighbor.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || device == "" {
			continue
		}
		rows = append(rows, ClientEvidence{Interface: device, Address: addr.String(), MAC: mac.String(), Source: "neighbor-v6"})
	}
	return rows, nil
}

func ParseDnsmasqClientLeases(raw []byte, interfaces map[string][]netip.Prefix, now time.Time) ([]ClientEvidence, error) {
	rows := []ClientEvidence{}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) == 2 && f[0] == "duid" {
			continue
		}
		if len(f) != 5 {
			return nil, ErrClientEvidence
		}
		expiry, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || expiry < 0 {
			return nil, ErrClientEvidence
		}
		if expiry > 0 && !time.Unix(expiry, 0).After(now) {
			continue
		}
		ip, err := netip.ParseAddr(f[2])
		if err != nil || !ip.Is4() {
			continue
		}
		name := ""
		for iface, prefixes := range interfaces {
			for _, p := range prefixes {
				if p.Contains(ip) {
					if name != "" && name != iface {
						name = ""
						goto ambiguous
					}
					name = iface
				}
			}
		}
	ambiguous:
		if name == "" {
			continue
		}
		host := f[3]
		if host == "*" {
			host = ""
		}
		rows = append(rows, ClientEvidence{Interface: name, Address: ip.String(), MAC: f[1], Hostname: host, Source: "dhcp-v4"})
	}
	if scanner.Err() != nil {
		return nil, ErrClientEvidence
	}
	return rows, nil
}
