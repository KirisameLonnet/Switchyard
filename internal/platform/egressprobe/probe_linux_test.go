//go:build linux

package egressprobe

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func validConfig() domain.EgressProbeConfig {
	config := domain.DefaultEgressProbeConfig()
	config.Target = netip.MustParseAddr("203.0.113.7")
	config.Port = 443
	config.Timeout = 2 * time.Second
	return config
}

func TestNewRefusesUnsafeDevicesAndMarks(t *testing.T) {
	config := validConfig()
	for _, test := range []struct {
		name   string
		device string
		mark   uint32
		config domain.EgressProbeConfig
	}{
		{"empty device", "", 0x100, config},
		{"path in device", "../lo", 0x100, config},
		{"device traversal", "..", 0x100, config},
		{"device too long", string(make([]byte, 15)) + "x", 0x100, config},
		{"device with space", "tun 0", 0x100, config},
		{"device with slash", "tun/0", 0x100, config},
		{"zero mark", "tun0", 0, config},
		{"empty config", "tun0", 0x100, domain.EgressProbeConfig{}},
		{"dns name target", "tun0", 0x100, func() domain.EgressProbeConfig { c := config; c.Target = netip.Addr{}; return c }()},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.device, test.mark, test.config); !errors.Is(err, ErrEgressProbeConfig) {
				t.Fatalf("unsafe plan accepted: %v", err)
			}
		})
	}
	if probe, err := New("tun0", 0x100, validConfig()); err != nil || probe.Device() != "tun0" || probe.Mark() != 0x100 {
		t.Fatalf("safe plan refused: %+v %v", probe, err)
	}
}

func TestRunRefusesOutsideLinuxRoot(t *testing.T) {
	probe, err := New("lo", 0x100, validConfig())
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root observes the real environment check")
	}
	if _, err := probe.Run(t.Context(), time.Now()); !errors.Is(err, ErrEgressProbeEnvironment) {
		t.Fatalf("unprivileged probe was attempted: %v", err)
	}
}
