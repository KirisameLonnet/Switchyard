//go:build freebsd

package opnsense

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var previousPolicyActionDigests = []string{
	"20d1860d2380ff14d4df28c6ddd4374c71fa0bb4483f1076cfaf4c386c7ab5da", // 0e1d4ec
	"a434d511d8265290ec4fbd82241852b4071bb49eea0037b34430e720d07a25b9", // 5b62e33
}

func InstallNativeActions(ctx context.Context) error {
	version, err := query(ctx, "/usr/local/sbin/opnsense-version")
	if err != nil || os.Geteuid() != 0 {
		return ErrInventoryPlatform
	}
	if strings.TrimSpace(version) != "OPNsense 26.1.11_10 (amd64)" {
		return unsupportedOPNsensePlatform(version, "")
	}
	const scripts = "/usr/local/opnsense/scripts/Switchyard"
	const registry = "/usr/local/opnsense/service/conf/actions.d"
	if err := os.Mkdir(scripts, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	for _, directory := range []string{scripts, registry} {
		var info unix.Stat_t
		if unix.Lstat(directory, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Uid != 0 || info.Mode&0022 != 0 {
			return errors.New("OPNsense native action directory is not managed by root")
		}
	}
	for _, item := range []struct {
		path  string
		data  []byte
		prior []string
	}{
		{filepath.Join(scripts, "scoped_filter.php"), scopedFilterScript, nil},
		{filepath.Join(scripts, "policy_filter.php"), policyFilterScript, previousPolicyActionDigests},
		{filepath.Join(registry, "actions_switchyard.conf"), scopedGatewayActions, nil},
	} {
		if err := installNativeAction(item.path, item.data, item.prior); err != nil {
			return err
		}
	}
	if result, err := runManagedConfigd(ctx, 6*time.Second, nil, "switchyard", "gateway-probe"); err == nil && strings.TrimSpace(result) == supportedGatewayProbe {
		return nil
	}
	// A configd restart stops and starts the daemon and can take several
	// seconds on a busy node, so it is not bound by the 3 s query limit. The
	// actions are usable only once the probe answers, so wait for that.
	if _, err := queryCommandTimeout(ctx, configdRestartTimeout, nil, nil, "/usr/sbin/service", "configd", "restart"); err != nil {
		return fmt.Errorf("load Switchyard actions in configd: %w", err)
	}
	return waitNativeActions(ctx)
}

const (
	configdRestartTimeout = 60 * time.Second
	configdReadyTimeout   = 60 * time.Second
)

// waitNativeActions polls the registered gateway probe until configd serves the
// installed actions or the readiness window ends.
func waitNativeActions(ctx context.Context) error {
	deadline := time.Now().Add(configdReadyTimeout)
	var last error
	for {
		result, err := runManagedConfigd(ctx, 6*time.Second, nil, "switchyard", "gateway-probe")
		if err == nil && strings.TrimSpace(result) == supportedGatewayProbe {
			return nil
		}
		last = err
		if err == nil {
			last = errors.New("unexpected gateway probe answer")
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("Switchyard actions are not served by configd after restart: %w", last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func installNativeAction(name string, content []byte, prior []string) error {
	var upgrade string
	if _, err := os.Lstat(name); err == nil {
		if mismatch := nativeAssetMismatch(name, content); mismatch != "" {
			upgrade = approvedNativeAction(name, prior)
			if upgrade == "" {
				return errors.New(mismatch)
			}
		} else {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(name)
	file, err := os.CreateTemp(parent, ".switchyard-install-")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	_, writeErr := file.Write(content)
	if err := errors.Join(writeErr, file.Chmod(0644), file.Sync(), file.Close()); err != nil {
		return err
	}
	if upgrade != "" {
		if approvedNativeAction(name, prior) != upgrade {
			return fmt.Errorf("asset %s changed during upgrade", name)
		}
		if err := os.Rename(tmp, name); err != nil {
			return err
		}
	} else {
		if err := os.Link(tmp, name); err != nil {
			return err
		}
		if err := os.Remove(tmp); err != nil {
			return err
		}
	}
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func approvedNativeAction(name string, prior []string) string {
	if len(prior) == 0 {
		return ""
	}
	file, stat, err := openNativeAsset(name)
	if err != nil {
		return ""
	}
	defer file.Close()
	if stat.Size > 1<<20 {
		return ""
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, stat.Size+1))
	if err != nil || n != stat.Size {
		return ""
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if !slices.Contains(prior, digest) {
		return ""
	}
	return digest
}
