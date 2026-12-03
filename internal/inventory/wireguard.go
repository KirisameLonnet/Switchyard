package inventory

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"switchyard/internal/domain"
)

var ErrWireGuardEvidence = errors.New("native WireGuard evidence is incomplete or inconsistent")

const MaxWireGuardEvidenceBytes = 1 << 20

// ParseWireGuardEvidence accepts the machine output of three public wg
// queries. It returns public key digests, AllowedIPs and handshake times.
func ParseWireGuardEvidence(publicKeys, allowedIPs, handshakes []byte) (map[string]*domain.InventoryWireGuardInterface, error) {
	if len(publicKeys) > MaxWireGuardEvidenceBytes || len(allowedIPs) > MaxWireGuardEvidenceBytes || len(handshakes) > MaxWireGuardEvidenceBytes {
		return nil, ErrWireGuardEvidence
	}
	result := map[string]*domain.InventoryWireGuardInterface{}
	seen := map[string]bool{}
	for _, row := range wireGuardRows(publicKeys) {
		if len(row) != 2 || seen[row[0]] {
			return nil, ErrWireGuardEvidence
		}
		seen[row[0]] = true
		if row[1] == "(none)" {
			continue
		}
		digest, err := WireGuardKeyDigest(row[1])
		if err != nil {
			return nil, err
		}
		result[row[0]] = &domain.InventoryWireGuardInterface{LocalKeyDigest: digest, Peers: []domain.InventoryWireGuardPeer{}}
	}
	type key struct{ iface, digest string }
	stamps := map[key]int64{}
	for _, row := range wireGuardRows(handshakes) {
		if len(row) != 3 || result[row[0]] == nil {
			return nil, ErrWireGuardEvidence
		}
		digest, err := WireGuardKeyDigest(row[1])
		stamp, stampErr := strconv.ParseInt(row[2], 10, 64)
		k := key{row[0], digest}
		if _, duplicate := stamps[k]; duplicate || err != nil || stampErr != nil || stamp < 0 {
			return nil, ErrWireGuardEvidence
		}
		stamps[k] = stamp
	}
	totals := map[string]int{}
	for _, row := range wireGuardRows(allowedIPs) {
		if len(row) < 3 || result[row[0]] == nil {
			return nil, ErrWireGuardEvidence
		}
		info := result[row[0]]
		digest, err := WireGuardKeyDigest(row[1])
		k := key{row[0], digest}
		stamp, found := stamps[k]
		prefixes, prefixErr := parseWireGuardAllowedIPs(row[2:])
		if err != nil || prefixErr != nil || !found || digest == info.LocalKeyDigest ||
			totals[row[0]]+len(prefixes) > domain.MaxInventoryWireGuardPrefixes || len(info.Peers) == domain.MaxInventoryWireGuardPrefixes {
			return nil, ErrWireGuardEvidence
		}
		totals[row[0]] += len(prefixes)
		info.Peers = append(info.Peers, domain.InventoryWireGuardPeer{PublicKeyDigest: digest, AllowedIPs: prefixes, LastHandshakeUnix: stamp})
		delete(stamps, k)
	}
	if len(stamps) != 0 {
		return nil, ErrWireGuardEvidence
	}
	for _, info := range result {
		slices.SortFunc(info.Peers, func(a, b domain.InventoryWireGuardPeer) int {
			return strings.Compare(a.PublicKeyDigest, b.PublicKeyDigest)
		})
	}
	return result, nil
}

func wireGuardRows(raw []byte) [][]string {
	var rows [][]string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if fields := strings.Fields(line); len(fields) != 0 {
			rows = append(rows, fields)
		}
	}
	return rows
}

// WireGuardKeyDigest converts a native public key into its inventory identity.
func WireGuardKeyDigest(raw string) (string, error) {
	var zero [32]byte
	key, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(key) != len(zero) || slices.Equal(key, zero[:]) {
		return "", ErrWireGuardEvidence
	}
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:]), nil
}

func parseWireGuardAllowedIPs(fields []string) ([]netip.Prefix, error) {
	out := []netip.Prefix{}
	if len(fields) == 1 && fields[0] == "(none)" {
		return out, nil
	}
	for _, address := range strings.FieldsFunc(strings.Join(fields, " "), func(c rune) bool { return c == ',' || c == ' ' }) {
		p, err := netip.ParsePrefix(address)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() || len(out) == domain.MaxInventoryWireGuardPrefixes {
			return nil, ErrWireGuardEvidence
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, ErrWireGuardEvidence
	}
	slices.SortFunc(out, domain.CompareInventoryWireGuardPrefix)
	for i := 1; i < len(out); i++ {
		if out[i-1] == out[i] {
			return nil, ErrWireGuardEvidence
		}
	}
	return out, nil
}
