//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
	"switchyard/internal/platform/durablefile"
)

var ErrGatewayMutation = errors.New("OPNsense scoped native gateway write was not verified")
var ErrGatewayConflict = errors.New("OPNsense native gateway or ownership changed")

type GatewayObservationConflict struct {
	Digest     string
	ObservedAt time.Time
}

func (e *GatewayObservationConflict) Error() string { return ErrGatewayConflict.Error() }
func (e *GatewayObservationConflict) Unwrap() error { return ErrGatewayMutation }

const configdCTL = "/usr/local/sbin/configctl"
const GatewayJournalDirectory = "/conf/switchyard"

//go:embed native/actions_switchyard.conf
var scopedGatewayActions []byte

const supportedGatewayProbe = `{"status":"supported","schema":"switchyard.opnsense-configd-gateway.v1"}`

func CheckGatewayMutationSupport(ctx context.Context) error {
	if ctx == nil {
		return ErrGatewayMutation
	}
	for _, asset := range []struct {
		path     string
		expected []byte
	}{
		{"/usr/local/opnsense/scripts/Switchyard/scoped_filter.php", scopedFilterScript},
		{"/usr/local/opnsense/service/conf/actions.d/actions_switchyard.conf", scopedGatewayActions},
	} {
		if detail := nativeAssetMismatch(asset.path, asset.expected); detail != "" {
			return fmt.Errorf("%w: registered Switchyard configd plugin is unavailable: %s", ErrGatewayMutation, detail)
		}
	}
	// The probe runs a configd worker that has to load the vendor framework
	// before it answers, like the registered reload action, so it gets that
	// action's budget instead of the short read-only observation timeout.
	result, err := runManagedConfigd(ctx, 15*time.Second, nil, "switchyard", "gateway-probe")
	if err != nil {
		return fmt.Errorf("%w: native gateway capability probe failed: %v", ErrGatewayMutation, err)
	}
	if trimmed := strings.TrimSpace(result); trimmed != supportedGatewayProbe {
		return fmt.Errorf("%w: native gateway capability probe reported %s", ErrGatewayMutation, trimmed)
	}
	return nil
}

// nativeAssetMismatch returns an empty string when the installed asset is the
// exact embedded file. Otherwise it reports the first difference so an
// installation fault stays distinguishable from a capability fault.
func nativeAssetMismatch(path string, expected []byte) string {
	file, info, err := openNativeAsset(path)
	if err != nil {
		return err.Error()
	}
	defer file.Close()
	if info.Size != int64(len(expected)) {
		return fmt.Sprintf("asset %s: size %d, expected %d", path, info.Size, len(expected))
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
	if err != nil {
		return "asset " + path + ": " + err.Error()
	}
	if bytes.Equal(raw, expected) {
		return ""
	}
	offset := 0
	for offset < len(raw) && offset < len(expected) && raw[offset] == expected[offset] {
		offset++
	}
	return fmt.Sprintf("asset %s: content differs at byte %d", path, offset)
}

func openNativeAsset(path string) (*os.File, unix.Stat_t, error) {
	var info unix.Stat_t
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, info, fmt.Errorf("asset %s: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	if err := unix.Fstat(fd, &info); err != nil {
		file.Close()
		return nil, info, fmt.Errorf("asset %s: %w", path, err)
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Uid != 0 || info.Mode&0022 != 0 || info.Nlink != 1 {
		file.Close()
		return nil, info, fmt.Errorf("asset %s: type=%#o uid=%d mode=%#o nlink=%d", path, info.Mode&unix.S_IFMT, info.Uid, info.Mode&07777, info.Nlink)
	}
	return file, info, nil
}

type guardedGatewayChange struct {
	gatewayChange
	PreviousInterface string `json:"previousInterface"`
	PreviousDevice    string `json:"previousDevice"`
	PreviousHop       string `json:"previousHop"`
	TargetDevice      string `json:"targetDevice"`
}

// SetGatewayBatch compares and persists only the owned gateway leaves. The
// executor supplies its persistent node lock and records the operation first.
func SetGatewayBatch(ctx context.Context, lock *os.File, rules []domain.OPNsenseRuleEvidence, restore bool) error {
	if ctx == nil || lock == nil || len(rules) == 0 || len(rules) > maxScopedGateways {
		return ErrGatewayMutation
	}
	changes := make([]guardedGatewayChange, 0, len(rules))
	for _, proof := range rules {
		if !proof.Valid() {
			return ErrGatewayMutation
		}
		rule := proof.Rule
		previous, next := rule.CurrentGateway, rule.TargetGateway
		if restore {
			previous, next = next, previous
		}
		changes = append(changes, guardedGatewayChange{
			gatewayChange: gatewayChange{UUID: rule.UUID, Lease: rule.Lease, Digest: rule.ModelDigest,
				Previous: previous.Name, Next: next.Name, OutInterface: next.InterfaceKey, NextHop: next.NextHop.String()},
			PreviousInterface: previous.InterfaceKey, PreviousDevice: previous.Device, PreviousHop: previous.NextHop.String(), TargetDevice: next.Device})
	}
	request, err := json.Marshal(changes)
	if err != nil || len(request) > 64<<10 {
		return ErrGatewayMutation
	}
	nonce, discard, err := writeGatewayRequest(request)
	if err != nil {
		return err
	}
	defer discard()
	raw, err := runManagedConfigd(ctx, 8*time.Second, lock, "switchyard", "gateway-write", nonce)
	if err != nil || !validMutationReply(raw, changes) {
		var reply struct{ Status string }
		if json.Unmarshal([]byte(raw), &reply) == nil && validGateway(reply.Status) {
			switch reply.Status {
			case "rule-conflict", "ownership-conflict", "gateway-conflict", "unknown-rule", "unsupported-rule":
				return fmt.Errorf("%w: native model response %s", ErrGatewayConflict, reply.Status)
			}
			return fmt.Errorf("%w: native model response %s", ErrGatewayMutation, reply.Status)
		}
		return fmt.Errorf("%w: native model process: %v", ErrGatewayMutation, err)
	}
	if err := syncNativeConfig(); err != nil {
		return fmt.Errorf("%w: durable native configuration: %v", ErrGatewayMutation, err)
	}
	return nil
}

func writeGatewayRequest(request []byte) (string, func(), error) {
	var seed [24]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return "", nil, ErrGatewayMutation
	}
	nonce := hex.EncodeToString(seed[:])
	path := GatewayJournalDirectory + "/gateway-request-" + nonce + ".json"
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", nil, ErrGatewayMutation
	}
	discard := func() { _ = os.Remove(path) }
	_, err = file.Write(request)
	if errors.Join(err, file.Close()) != nil {
		discard()
		return "", nil, ErrGatewayMutation
	}
	return nonce, discard, nil
}

func validMutationReply(raw string, changes []guardedGatewayChange) bool {
	var reply struct {
		Status string `json:"status"`
		Rules  []struct {
			UUID    string `json:"uuid"`
			Lease   string `json:"lease"`
			Digest  string `json:"digest"`
			Gateway string `json:"gateway"`
		} `json:"rules"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF ||
		reply.Status != "saved" && reply.Status != "already-current" || len(reply.Rules) != len(changes) {
		return false
	}
	for i, change := range changes {
		row := reply.Rules[i]
		if row.UUID != change.UUID || row.Lease != change.Lease || row.Digest != change.Digest || row.Gateway != change.Next {
			return false
		}
	}
	return true
}

func syncNativeConfig() error {
	fd, err := unix.Open("/conf/config.xml", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return err
	}
	// The vendor owns this fixed path and controls its service account. Do
	// not change or reinterpret that account when making its writes durable.
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Mode&0022 != 0 {
		return errors.New("native config is not a regular file with protected writes")
	}
	return durablefile.Sync(fd)
}

// ReloadGatewayPF invokes OPNsense's registered filter reload action.
// Its output cannot prove activation. Callers must read back model and PF.
func ReloadGatewayPF(ctx context.Context, lock *os.File) error {
	if ctx == nil || lock == nil {
		return ErrGatewayMutation
	}
	if _, err := runManagedConfigd(ctx, 15*time.Second, lock, "filter", "reload", "skip_alias"); err != nil {
		return fmt.Errorf("%w: native reload command: %v", ErrGatewayMutation, err)
	}
	return nil
}

func runManagedConfigd(ctx context.Context, timeout time.Duration, lock *os.File, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	worker := exec.Command(configdCTL, args...)
	worker.Dir = "/"
	worker.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"}
	// The configd caller retains the node lock until the registered action
	// returns, even if the agent has timed out or been killed. A read-only
	// probe passes no lock and only needs the action's own serialization.
	if lock != nil {
		worker.ExtraFiles = []*os.File{lock}
	}
	var output, diagnostic commandOutput
	worker.Stdout = &output
	worker.Stderr = &diagnostic
	if err := worker.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- worker.Wait() }()
	finish := func(err error) (string, error) {
		if message := strings.TrimSpace(diagnostic.buffer.String()); err != nil && message != "" {
			return output.buffer.String(), fmt.Errorf("%w: %s", err, message)
		}
		return output.buffer.String(), err
	}
	select {
	case err := <-done:
		return finish(err)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// ObserveGatewayBatch compares the current model and ordered active PF to the
// selected side of the frozen batch, without undoing unrelated native edits.
func ObserveGatewayBatch(ctx context.Context, rules []domain.OPNsenseRuleEvidence, after bool) ([]domain.OPNsenseRuleEvidence, error) {
	if ctx == nil || len(rules) == 0 || len(rules) > maxScopedGateways {
		return nil, ErrGatewayMutation
	}
	observed := make([]domain.OPNsenseRuleEvidence, 0, len(rules))
	for _, proof := range rules {
		expected := proof.Rule
		if !proof.Valid() {
			return nil, ErrGatewayMutation
		}
		if after {
			expected.CurrentGateway = expected.TargetGateway
		}
		current, err := ObserveScopedRule(ctx, expected.UUID, expected.Lease, expected.TargetGateway.Name)
		if err != nil || len(observed) != 0 && current.PFRulesDigest != observed[0].PFRulesDigest {
			return nil, ErrGatewayMutation
		}
		if current.Rule != expected {
			observedAt := time.Now().UTC()
			raw, err := json.Marshal(current)
			if err != nil {
				return nil, ErrGatewayMutation
			}
			return nil, &GatewayObservationConflict{Digest: hashObservation(string(raw)), ObservedAt: observedAt}
		}
		observed = append(observed, current)
	}
	return observed, nil
}

// CheckGatewayPaths confirms the leased first hops and either an exact
// authorized FIB-0 return or the legacy directly attached return.
func CheckGatewayPaths(ctx context.Context, rules []domain.OPNsenseRuleEvidence, candidate bool, returns []domain.OPNsenseReturnRoute) error {
	if ctx == nil || len(rules) == 0 || len(rules) > maxScopedGateways || !ValidGatewayReturnRoutes(rules, returns) {
		return ErrGatewayMutation
	}
	for i, proof := range rules {
		if !proof.Valid() {
			return ErrGatewayMutation
		}
		rule := proof.Rule
		gateways := []domain.OPNsenseGateway{rule.CurrentGateway}
		if candidate && rule.CurrentGateway != rule.TargetGateway {
			gateways = append(gateways, rule.TargetGateway)
		}
		for _, gateway := range gateways {
			address := gateway.NextHop
			if address.IsLinkLocalUnicast() {
				address = address.WithZone(gateway.Device)
			}
			route, err := nativeRouteTo(ctx, address)
			if err != nil || !route.direct || route.device != gateway.Device {
				return ErrGatewayMutation
			}
		}
		if len(returns) != 0 {
			target := rule.Source
			if target.Is6() && target.IsLinkLocalUnicast() {
				target = target.WithZone(rule.Device)
			}
			reply, err := ObserveReturnRoute(ctx, target)
			if err != nil || reply != returns[i] {
				return ErrReturnRoute
			}
			continue
		}
		reply, err := nativeRouteTo(ctx, rule.Source)
		if err != nil || !reply.direct || reply.device != rule.Device {
			return ErrGatewayMutation
		}
	}
	return nil
}
