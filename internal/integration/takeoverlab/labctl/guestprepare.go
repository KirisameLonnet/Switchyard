//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// upgradedImagePath names the cached image that already carries the pinned
// release. The upgrade needs the public update mirror, so it runs once in an
// isolated preparation boot; every replica boot afterwards starts from this
// file and no guest has any NIC outside the replica.
func upgradedImagePath(g Guest) string {
	stem := strings.TrimSuffix(g.Image, filepath.Ext(g.Image))
	return filepath.Join(imageCache(), stem+"-to-"+g.UpgradeTo+".qcow2")
}

// guestBasePath is the disk image a guest's overlay is layered on.
func guestBasePath(g Guest) string {
	if g.UpgradeTo != "" {
		return upgradedImagePath(g)
	}
	return filepath.Join(imageCache(), g.Image)
}

func guestBaseFormat(g Guest) string {
	if g.UpgradeTo != "" {
		return "qcow2"
	}
	if g.ImageKind == "" {
		return "qcow2"
	}
	return g.ImageKind
}

// ensureUpgradedBase builds the upgraded image when it is missing. The
// preparation guest has exactly one NIC, a user-mode one for the mirror, and
// never joins a replica segment.
func ensureUpgradedBase(t *Topology, g Guest, log io.Writer) error {
	target := upgradedImagePath(g)
	if _, err := os.Stat(target); err == nil {
		return nil
	}
	fmt.Fprintf(log, "guest %s: preparing %s once (needs the public update mirror through a user-mode NIC)\n", g.Name, filepath.Base(target))
	prep := g
	prep.Name = g.Name + "-prep"
	prep.NICs = nil
	prep.ManagementNIC = true
	prep.baseOverride = filepath.Join(imageCache(), g.Image)
	defer stopGuest(prep)
	st, err := startGuest(t, prep, &State{})
	if err != nil {
		return err
	}
	sess, err := openGuest(prep, st)
	if err != nil {
		return err
	}
	if err := sess.bootstrap(300 * time.Second); err != nil {
		sess.Close()
		return err
	}
	next, err := upgradeOPNsense(sess, st, g, log, opnsenseNIC(0))
	if err != nil {
		return err
	}
	// Without a saved config.xml the firmware offers its configuration importer
	// on the next boot, which is how the replica loads its rendered config.
	if _, err := next.run("rm -f /conf/config.xml /conf/backup/* /conf/event_config_changed.json; sync; sync", 60*time.Second); err != nil {
		return fmt.Errorf("clear config before caching: %w", err)
	}
	// A graceful poweroff would let the firmware write config.xml again, so the
	// disk is released right after the sync; UFS soft updates keep it consistent
	// and the next boot runs its normal file system check.
	next.Close()
	_, _ = command("docker", "stop", "-t", "30", "swy1422-"+prep.Name)
	partial := target + ".part"
	_ = os.Remove(partial)
	dir := filepath.Dir(st.Disk)
	if out, err := command("docker", "run", "--rm", "--entrypoint", "qemu-img",
		"-v", imageCache()+":"+imageCache(), "-v", dir+":"+dir, qemuImage,
		"convert", "-O", "qcow2", st.Disk, partial); err != nil {
		return fmt.Errorf("flatten upgraded image: %w: %s", err, strings.TrimSpace(out))
	}
	if err := os.Chmod(partial, 0o644); err != nil {
		return err
	}
	if err := os.Rename(partial, target); err != nil {
		return err
	}
	_ = os.Remove(st.Disk)
	fmt.Fprintf(log, "guest %s: cached %s\n", g.Name, target)
	return nil
}
