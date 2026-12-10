// Package egressprobe performs one active liveness probe through a registered
// egress device on Linux.
//
// The probe socket is pinned in two independent ways:
//
//   - SO_BINDTODEVICE forces the socket onto the egress device, so the FIB
//     cannot send the probe out of another egress or the main default route.
//   - SO_MARK sets a dedicated probe mark. Business policy rules select by the
//     policy marks the node allocates, so no policy rule, RPDB lookup or nft
//     verdict matches probe traffic. The node must reserve a mark value that is
//     not a policy mark; this package cannot verify that allocation.
//
// Together they keep the probe out of the policy path the probe is meant to
// measure: a probe redirected by business policy would prove nothing about the
// egress under test.
//
// The target is an operator-registered literal IP address. No name is ever
// resolved, so DNS failure cannot be mistaken for egress failure.
package egressprobe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

var (
	ErrEgressProbeConfig      = errors.New("invalid egress probe configuration or device")
	ErrEgressProbeEnvironment = errors.New("egress probe requires a Linux root node")
)

// Probe is one egress's probe plan. Construct it with New so an invalid device,
// mark or config is refused before any socket is opened.
type Probe struct {
	device string
	mark   uint32
	config domain.EgressProbeConfig
}

// New validates a probe plan. The device must be a plain interface name (no
// paths, no traversal); the mark must be nonzero and must not be a policy mark,
// which the node allocates elsewhere.
func New(device string, mark uint32, config domain.EgressProbeConfig) (Probe, error) {
	if !validDevice(device) || mark == 0 || !config.Valid() {
		return Probe{}, ErrEgressProbeConfig
	}
	return Probe{device: device, mark: mark, config: config}, nil
}

func (p Probe) Device() string                   { return p.device }
func (p Probe) Mark() uint32                     { return p.mark }
func (p Probe) Config() domain.EgressProbeConfig { return p.config }

// Run executes one probe and returns the evidence timestamped at the given
// start time plus the measured latency. It never mutates routing or firewall
// state. at must be the caller's clock, so the health state machine's time
// source stays injected. A failed probe, including an unreadable carrier, is
// evidence, not an error. The error return is reserved for a refused
// environment or a plan that is invalid after construction.
func (p Probe) Run(ctx context.Context, at time.Time) (domain.EgressProbeResult, error) {
	if ctx == nil || at.IsZero() || !validDevice(p.device) || p.mark == 0 || !p.config.Valid() {
		return domain.EgressProbeResult{}, ErrEgressProbeConfig
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return domain.EgressProbeResult{}, ErrEgressProbeEnvironment
	}
	result := domain.EgressProbeResult{ObservedAt: at.UTC()}
	carrier, err := carrierUp(p.device)
	if err != nil {
		result.Failure = domain.EgressProbeCarrierUnknown
		return result, nil
	}
	if !carrier {
		result.Failure = domain.EgressProbeCarrierDown
		return result, nil
	}
	result.CarrierUp = true

	probeCtx, cancel := context.WithTimeout(ctx, p.config.Timeout)
	defer cancel()
	start := time.Now()
	err = p.exchange(probeCtx)
	result.Latency = min(time.Since(start), domain.EgressProbeMaxLatency)
	if err == nil && probeCtx.Err() == nil {
		result.Reachable = true
		return result, nil
	}
	if err == nil {
		err = probeCtx.Err()
	}
	switch {
	case errors.Is(err, errUnexpectedStatus):
		result.Failure = domain.EgressProbeUnexpectedStatus
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(probeCtx.Err(), context.DeadlineExceeded):
		result.Failure = domain.EgressProbeTimedOut
	default:
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			result.Failure = domain.EgressProbeTimedOut
		} else {
			result.Failure = domain.EgressProbeUnreachable
		}
	}
	return result, nil
}

var errUnexpectedStatus = errors.New("probe target answered a status other than 204")

func (p Probe) exchange(ctx context.Context) error {
	dialer := p.dialer()
	address := netip.AddrPortFrom(p.config.Target, p.config.Port).String()
	switch p.config.Method {
	case domain.EgressProbeTCP:
		connection, err := dialer.DialContext(ctx, network(p.config.Target), address)
		if err != nil {
			return err
		}
		return connection.Close()
	case domain.EgressProbeHTTP:
		transport := &http.Transport{
			// No proxy from the environment: a probe must not be answered by a
			// local or upstream proxy.
			Proxy:             nil,
			DisableKeepAlives: true,
			// The dialer is the only place the probe binds device and mark.
			DialContext: dialer.DialContext,
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport,
			// A redirect is not the expected 204; do not follow it.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		path := p.config.Path
		if path == "" {
			path = "/"
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+path, nil)
		if err != nil {
			return err
		}
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		// Drain a bounded body so the probe counts a complete exchange and a
		// large body cannot stall it.
		_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		closeErr := response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			return errors.Join(errUnexpectedStatus, readErr, closeErr)
		}
		return errors.Join(readErr, closeErr)
	default:
		return ErrEgressProbeConfig
	}
}

func (p Probe) dialer() *net.Dialer {
	return &net.Dialer{Timeout: p.config.Timeout, ControlContext: func(_ context.Context, _, _ string, socket syscall.RawConn) error {
		var setErr error
		controlErr := socket.Control(func(fd uintptr) {
			if setErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, p.device); setErr == nil {
				setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(p.mark))
			}
		})
		return errors.Join(controlErr, setErr)
	}}
}

func network(target netip.Addr) string {
	if target.Is4() {
		return "tcp4"
	}
	return "tcp6"
}

// carrierUp reads the kernel's carrier flag. The kernel refuses the read with
// EINVAL for an interface that is administratively down: the device exists but
// cannot carry traffic, so it counts as no carrier. Any other read error, such
// as ENOENT after the device disappeared, is returned so a vanished device is
// never silently read as down or up.
func carrierUp(device string) (bool, error) {
	raw, err := os.ReadFile(filepath.Join("/sys/class/net", device, "carrier"))
	if errors.Is(err, unix.EINVAL) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(raw)) {
	case "1":
		return true, nil
	case "0":
		return false, nil
	}
	return false, ErrEgressProbeConfig
}

func validDevice(device string) bool {
	if device == "" || len(device) >= unix.IFNAMSIZ || filepath.Base(device) != device || device == "." || device == ".." {
		return false
	}
	return strings.IndexFunc(device, func(ch rune) bool {
		return !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.' || ch == ':')
	}) < 0
}
