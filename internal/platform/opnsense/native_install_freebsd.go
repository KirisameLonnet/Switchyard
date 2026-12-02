//go:build freebsd

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func InstallNativeActions(ctx context.Context) error {
	version, err := query(ctx, "/usr/local/sbin/opnsense-version")
	if err != nil || os.Geteuid() != 0 || strings.TrimSpace(version) != "OPNsense 26.1.11_10 (amd64)" {
		return ErrInventoryPlatform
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
		path string
		data []byte
	}{
		{filepath.Join(scripts, "scoped_filter.php"), scopedFilterScript},
		{filepath.Join(scripts, "policy_filter.php"), policyFilterScript},
		{filepath.Join(registry, "actions_switchyard.conf"), scopedGatewayActions},
	} {
		if err := installNativeAction(item.path, item.data); err != nil {
			return err
		}
	}
	if result, err := runManagedConfigd(ctx, 6*time.Second, nil, "switchyard", "gateway-probe"); err == nil && strings.TrimSpace(result) == supportedGatewayProbe {
		return nil
	}
	if _, err := query(ctx, "/usr/sbin/service", "configd", "restart"); err != nil {
		return fmt.Errorf("load Switchyard actions in configd: %w", err)
	}
	return nil
}

func installNativeAction(name string, content []byte) error {
	if _, err := os.Lstat(name); err == nil {
		if mismatch := nativeAssetMismatch(name, content); mismatch != "" {
			return errors.New(mismatch)
		}
		return nil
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
	if err := os.Link(tmp, name); err != nil {
		return err
	}
	if err := os.Remove(tmp); err != nil {
		return err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
