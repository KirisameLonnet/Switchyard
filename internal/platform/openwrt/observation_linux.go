//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"time"

	"switchyard/internal/inventory"
	"switchyard/internal/platform/linuxroute"
	"switchyard/internal/platform/shadowmode"
)

const observationLimit = 8 << 20

var ErrObservation = errors.New("OpenWrt native declaration or active state could not be observed")
var ErrPlatform = errors.New("unsupported-capability: expected OpenWrt 25.12.6 or ImmortalWrt 24.10.4 x86/64")
var ErrPending = errors.New("OpenWrt has staged native network or firewall edits")
var ErrChanged = errors.New("OpenWrt native declaration or active state changed while observed")

// ErrObservationRace marks only a disagreement between two reads taken inside
// one observation. It still matches ErrChanged; drift from recorded evidence
// must never use it.
var ErrObservationRace = fmt.Errorf("%w: two reads within one observation differ", ErrChanged)

// IsObservationRace reports whether err consists of nothing but an observation
// race, optionally wrapped in ErrChanged. A joined drift error makes it false.
// The kernel routing readers have their own names for the same event: two reads
// that differ, or a change notification during the read.
func IsObservationRace(err error) bool {
	if err == ErrObservationRace || err == linuxroute.ErrDrift || err == inventory.ErrLocalRoutingChanged {
		return true
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		found := false
		for _, child := range wrapped.Unwrap() {
			if child == ErrChanged {
				continue
			}
			if !IsObservationRace(child) {
				return false
			}
			found = true
		}
		return found
	case interface{ Unwrap() error }:
		return IsObservationRace(wrapped.Unwrap())
	}
	return false
}

// changedBetweenReads classifies a failed second read: a clean disagreement is
// a race, while a failing read keeps its own cause.
func changedBetweenReads(err error) error {
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	return ErrObservationRace
}

type Observation struct {
	SchemaVersion        string             `json:"schemaVersion"`
	Version              string             `json:"version"`
	Distribution         string             `json:"distribution,omitempty"`
	Revision             string             `json:"revision"`
	Target               string             `json:"target"`
	NetworkConfigDigest  string             `json:"networkConfigSha256"`
	FirewallConfigDigest string             `json:"firewallConfigSha256"`
	FW4GeneratedDigest   string             `json:"fw4GeneratedSha256"`
	FW4ActiveDigest      string             `json:"fw4ActiveSha256"`
	Interfaces           []NetworkInterface `json:"interfaces"`
}

type NetworkInterface struct {
	Section   string `json:"interface"`
	Device    string `json:"device,omitempty"`
	L3Device  string `json:"l3_device,omitempty"`
	Protocol  string `json:"proto"`
	Up        bool   `json:"up"`
	Available bool   `json:"available"`
	Pending   bool   `json:"pending"`
	Dynamic   bool   `json:"dynamic"`
}

type boardRelease struct {
	Distribution string `json:"distribution"`
	Version      string `json:"version"`
	Revision     string `json:"revision"`
	Target       string `json:"target"`
}

// Observe reads both declaration and running state. The distinct digests do
// not prove a ruleset match or grant permission to modify either state.
func Observe(ctx context.Context) (Observation, error) {
	if ctx == nil {
		return Observation{}, ErrObservation
	}
	if _, err := os.Lstat("/etc/openwrt_release"); err != nil {
		return Observation{}, ErrPlatform
	}
	first, err := readObservation(ctx)
	if err != nil {
		return Observation{}, err
	}
	second, err := readObservation(ctx)
	if err != nil {
		return Observation{}, err
	}
	if !reflect.DeepEqual(first, second) {
		return Observation{}, ErrObservationRace
	}
	return second, nil
}

func readObservation(ctx context.Context) (Observation, error) {
	var result Observation
	version, err := readSupportedRelease(ctx)
	if err != nil {
		return result, err
	}
	result.SchemaVersion = "switchyard.openwrt-native-observation.v1"
	result.Version, result.Revision, result.Target = version.Version, version.Revision, version.Target
	// Preserve canonical v1 observations of the original OpenWrt profile.
	// Derivative builds carry their distribution explicitly.
	if version.Distribution != "OpenWrt" {
		result.Distribution = version.Distribution
	}
	result.NetworkConfigDigest, err = readUCIDigest(ctx, "network")
	if err != nil {
		return Observation{}, err
	}
	result.FirewallConfigDigest, err = readUCIDigest(ctx, "firewall")
	if err != nil {
		return Observation{}, err
	}
	status, err := nativeQuery(ctx, "/bin/ubus", "call", "network.interface", "dump")
	if err != nil {
		return Observation{}, err
	}
	result.Interfaces, err = parseInterfaces(status)
	if err != nil {
		return Observation{}, err
	}
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || !bytes.Contains(generated, []byte("table inet fw4 {")) {
		return Observation{}, ErrObservation
	}
	active, err := nativeQuery(ctx, "/usr/sbin/nft", "--stateless", "list", "table", "inet", "fw4")
	if err != nil || !bytes.Contains(active, []byte("table inet fw4 {")) {
		return Observation{}, ErrObservation
	}
	result.FW4GeneratedDigest, result.FW4ActiveDigest = observationDigest(generated), observationDigest(normalizeFW4ActiveTable(active))
	return result, nil
}

// normalizeFW4ActiveTable drops only runtime IP elements inside Switchyard's
// own dynamic DNS sets (comment "switchyard:dns-set:..."). Set declarations,
// timeouts, sizes, comments, static sy_set_* sets, operator sets, and all
// chains/rules stay verbatim so any real ruleset change still fails ErrChanged.
func normalizeFW4ActiveTable(raw []byte) []byte {
	if !bytes.Contains(raw, []byte("\tset sy_dns_")) || !bytes.Contains(raw, []byte("\t\tcomment \"switchyard:dns-set:")) {
		return raw
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	var out []byte
	for i := 0; i < len(lines); {
		trimmed := bytes.TrimSuffix(lines[i], []byte("\n"))
		if !bytes.HasPrefix(trimmed, []byte("\tset sy_dns_")) || !bytes.HasSuffix(trimmed, []byte(" {")) {
			out = append(out, lines[i]...)
			i++
			continue
		}
		end := -1
		owned := false
		for j := i + 1; j < len(lines); j++ {
			line := lines[j]
			if bytes.HasPrefix(line, []byte("\t\tcomment \"switchyard:dns-set:")) {
				owned = true
			}
			if bytes.Equal(bytes.TrimSuffix(line, []byte("\n")), []byte("\t}")) {
				end = j
				break
			}
		}
		if end < 0 || !owned {
			stop := len(lines)
			if end >= 0 {
				stop = end + 1
			}
			for j := i; j < stop; j++ {
				out = append(out, lines[j]...)
			}
			i = stop
			continue
		}
		skippingElements := false
		for j := i; j <= end; j++ {
			line := lines[j]
			if skippingElements {
				if bytes.ContainsRune(line, '}') {
					skippingElements = false
				}
				continue
			}
			if bytes.HasPrefix(line, []byte("\t\telements = {")) {
				if !bytes.ContainsRune(line, '}') {
					skippingElements = true
				}
				continue
			}
			out = append(out, line...)
		}
		i = end + 1
	}
	return out
}

func readSupportedRelease(ctx context.Context) (boardRelease, error) {
	var system struct {
		Release boardRelease `json:"release"`
	}
	board, err := nativeQuery(ctx, "/bin/ubus", "call", "system", "board")
	if err != nil || json.Unmarshal(board, &system) != nil {
		return boardRelease{}, ErrObservation
	}
	version := system.Release
	if !supportedNativeRelease(version) {
		return boardRelease{}, unsupportedNativeRelease(version)
	}
	return version, nil
}

func supportedNativeRelease(v boardRelease) bool {
	return (v.Distribution == "OpenWrt" && v.Version == "25.12.6" || v.Distribution == "ImmortalWrt" && v.Version == "24.10.4") &&
		v.Target == "x86/64" && nativeIdentifier(v.Revision)
}

// unsupportedNativeRelease reports the exact board release that the node
// detected while keeping the support decision unchanged.
func unsupportedNativeRelease(v boardRelease) error {
	distribution, version, target := strings.TrimSpace(v.Distribution), strings.TrimSpace(v.Version), strings.TrimSpace(v.Target)
	if distribution == "" {
		distribution = "unknown distribution"
	}
	if version == "" {
		version = "unknown version"
	}
	if target == "" {
		target = "unknown target"
	}
	return fmt.Errorf("%w: detected %s %s %s is not in the supported list (OpenWrt 25.12.6 or ImmortalWrt 24.10.4, target x86/64); see docs/zh-CN/compatibility.md#固件升级与回退", ErrPlatform, distribution, version, target)
}

func readUCIDigest(ctx context.Context, name string) (string, error) {
	pending, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "changes", fmt.Sprintf(`{"config":%q}`, name))
	var state struct {
		Changes []json.RawMessage `json:"changes"`
	}
	if err != nil || json.Unmarshal(pending, &state) != nil || state.Changes == nil {
		return "", ErrObservation
	}
	if len(state.Changes) != 0 {
		return "", ErrPending
	}
	file, err := os.Open("/etc/config/" + name)
	if err != nil {
		return "", ErrObservation
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > observationLimit {
		return "", ErrObservation
	}
	raw, err := io.ReadAll(io.LimitReader(file, observationLimit+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return "", ErrObservation
	}
	return observationDigest(raw), nil
}

func parseInterfaces(raw []byte) ([]NetworkInterface, error) {
	var status struct {
		Rows []struct {
			NetworkInterface
			Up        *bool `json:"up"`
			Available *bool `json:"available"`
			Pending   *bool `json:"pending"`
			Dynamic   *bool `json:"dynamic"`
		} `json:"interface"`
	}
	if json.Unmarshal(raw, &status) != nil || status.Rows == nil || len(status.Rows) > 4096 {
		return nil, ErrObservation
	}
	interfaces := make([]NetworkInterface, 0, len(status.Rows))
	for _, row := range status.Rows {
		if !nativeIdentifier(row.Section) || !nativeIdentifier(row.Protocol) || row.Device != "" && !nativeIdentifier(row.Device) ||
			row.L3Device != "" && !nativeIdentifier(row.L3Device) || row.Up == nil || row.Available == nil ||
			row.Pending == nil || row.Dynamic == nil {
			return nil, ErrObservation
		}
		iface := row.NetworkInterface
		iface.Up, iface.Available, iface.Pending, iface.Dynamic = *row.Up, *row.Available, *row.Pending, *row.Dynamic
		interfaces = append(interfaces, iface)
	}
	slices.SortFunc(interfaces, func(left, right NetworkInterface) int { return strings.Compare(left.Section, right.Section) })
	for i := 1; i < len(interfaces); i++ {
		if interfaces[i-1].Section == interfaces[i].Section {
			return nil, ErrObservation
		}
	}
	return interfaces, nil
}

func nativeIdentifier(value string) bool {
	return value != "" && len(value) <= 64 && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '@')
	}) < 0
}

func observationDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

type boundedObservation struct{ bytes.Buffer }

func (b *boundedObservation) Write(raw []byte) (int, error) {
	if b.Len()+len(raw) > observationLimit {
		return 0, ErrObservation
	}
	return b.Buffer.Write(raw)
}

// nativeWriteQuery runs a native command that changes UCI, configd or a native
// service. Shadow mode refuses it before the command runs; nativeQuery stays the
// read-only path, so no call site can write by forgetting to check the mode.
func nativeWriteQuery(ctx context.Context, path string, args ...string) ([]byte, error) {
	if err := shadowmode.Write(); err != nil {
		return nil, err
	}
	return nativeQuery(ctx, path, args...)
}

func nativeQuery(ctx context.Context, path string, args ...string) ([]byte, error) {
	snapshot, _ := ctx.Value(nativeSnapshotKey{}).(*nativeSnapshot)
	if snapshot == nil {
		return nativeExec(ctx, path, args...)
	}
	key := strings.Join(append([]string{path}, args...), "\x00")
	if raw, found := snapshot.replies[key]; found {
		return bytes.Clone(raw), nil
	}
	raw, err := nativeExec(ctx, path, args...)
	if err == nil && !snapshot.frozen {
		snapshot.replies[key] = bytes.Clone(raw)
	}
	return raw, err
}

// nativeExec is replaced only by tests.
var nativeExec = execNativeQuery

func execNativeQuery(ctx context.Context, path string, args ...string) ([]byte, error) {
	output := new(boundedObservation)
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	cmd.Stdout = output
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil || output.Len() == 0 {
		return nil, ErrObservation
	}
	return output.Bytes(), nil
}
