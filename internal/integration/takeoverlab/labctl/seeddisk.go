//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// seedDisk carries first-boot scripts to a guest as a read-only FAT volume.
// Shipping the payload on a disk keeps the serial console free of bulk data:
// firmware consoles drop characters and fold long lines, which silently corrupts
// pasted scripts.
type seedDisk struct {
	path string
}

// buildSeedDisk creates a FAT image holding the given files and, when the
// guest declares offline packages, the extracted payload trees.
func buildSeedDisk(t *Topology, g Guest, files map[string]string, payloadDirs []string) (*seedDisk, error) {
	dir := filepath.Join(t.RuntimeDir, "guests")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp(dir, g.Name+"-seed.")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	for name, content := range files {
		path := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return nil, err
		}
	}
	img := filepath.Join(dir, g.Name+"-seed.img")
	_ = os.Remove(img)
	// 16 MiB is the smallest FAT16 volume mkfs.vfat accepts.
	if out, err := command("truncate", "-s", "16M", img); err != nil {
		return nil, fmt.Errorf("truncate seed: %w: %s", err, out)
	}
	if out, err := command("mkfs.vfat", "-n", "SWYSEED", "-F", "16", img); err != nil {
		return nil, fmt.Errorf("mkfs.vfat: %w: %s", err, out)
	}
	for name := range files {
		source := filepath.Join(work, name)
		// mcopy -s copies the source directory, so point it at the staged tree
		// root when the entry lives in a subdirectory; flat entries go direct.
		dir := filepath.Dir(name)
		if dir == "." {
			if out, err := command("mcopy", "-i", img, source, "::"+filepath.ToSlash(name)); err != nil {
				return nil, fmt.Errorf("mcopy %s: %w: %s", name, err, out)
			}
			continue
		}
		if out, err := command("mmd", "-i", img, "::"+filepath.ToSlash(dir)); err != nil && !strings.Contains(out, "exists") {
			return nil, fmt.Errorf("mmd %s: %w: %s", dir, err, out)
		}
		if out, err := command("mcopy", "-i", img, source, "::"+filepath.ToSlash(name)); err != nil {
			return nil, fmt.Errorf("mcopy %s: %w: %s", name, err, out)
		}
	}
	for i, dir := range payloadDirs {
		// Package payloads keep their absolute layout under root<N> so the guest
		// can merge a tree without a package manager. Copying the whole tree at
		// once avoids creating directories before mcopy needs them.
		target := fmt.Sprintf("::root%d", i)
		if out, err := command("mcopy", "-i", img, "-s", "-Q", "-D", "o", dir, target); err != nil {
			return nil, fmt.Errorf("mcopy payload %s: %w: %s", dir, err, out)
		}
	}
	return &seedDisk{path: img}, nil
}

// resolvePayloads maps declared payload names to directories in the local
// package cache, which fetch-images.sh populates.
func resolvePayloads(g Guest) []string {
	root := os.Getenv("SWITCHYARD_TAKEOVER_PAYLOADS")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		root = filepath.Join(home, ".cache", "switchyard", "images", "payloads")
	}
	var out []string
	for _, name := range g.Payloads {
		out = append(out, filepath.Join(root, name))
	}
	return out
}

// mountCommand returns the shell snippet that mounts the seed disk read-only.
// ImmortalWrt and OPNsense name the second virtio disk differently, so both
// candidates are tried.
func (s *seedDisk) mountCommand() string {
	return `SWY_MNT=""; for d in /dev/vdb /dev/ada1 /dev/vtbd1; do ` +
		`[ -b "$d" ] || continue; mkdir -p /mnt/swyseed; ` +
		`mount -t msdos -o ro "$d" /mnt/swyseed 2>/dev/null || mount -t vfat -o ro "$d" /mnt/swyseed 2>/dev/null || continue; ` +
		`SWY_MNT=/mnt/swyseed; break; done; [ -n "$SWY_MNT" ] && echo SEED_MOUNTED || echo SEED_MISSING`
}

// stepFiles renders every first-boot step as its own file on the seed disk so a
// failed step can be re-run by hand, and ships the WireGuard private keys the
// guest endpoints own.
func stepFiles(t *Topology, g Guest, steps []GuestStep) map[string]string {
	files := map[string]string{}
	if t.runtimeKeys != nil {
		for _, w := range t.Wireguard {
			if w.Node != g.Node {
				continue
			}
			files["secrets/"+w.Interface+".key"] = t.runtimeKeys.private[w.Node+":"+w.Interface] + "\n"
		}
	}
	index := make([]string, 0, len(steps))
	for i, step := range steps {
		name := fmt.Sprintf("%02d-%s.sh", i+1, step.Name)
		files[name] = "#!/bin/sh\n" + strings.Join(step.Lines, "\n") + "\n"
		index = append(index, name)
	}
	files["run-all.sh"] = "#!/bin/sh\nset -u\nfor f in " + strings.Join(index, " ") + "; do\n" +
		"\techo \"== $f\"\n\tsh /mnt/swyseed/$f || { echo \"STEP FAILED $f\"; exit 1; }\ndone\necho STEPS_OK\n"
	return files
}
