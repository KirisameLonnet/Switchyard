//go:build linux || freebsd

// Package nativepolicy reads only supported node-local policy sources.
package nativepolicy

import (
	"errors"
	"io"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
	"switchyard/internal/compiler"
)

type Source string

const (
	OpenWrtNetwork Source = "openwrt-network"
	OpenWrtBIRD    Source = "openwrt-bird"
	LinuxBIRD      Source = "linux-bird"
	OPNsenseFilter Source = "opnsense-filter"
)

var ErrSourceUnavailable = errors.New("native policy source is unavailable")

// Inspect reads a preset for this node. Callers authenticate the request and
// obtain its authorized subject/egress mappings before calling this function.
// No caller-supplied pathname is accepted, and raw bytes do not leave this
// package.
func Inspect(source Source, request compiler.NativeImportCatalogRequest) (compiler.NativeImportCatalog, error) {
	raw, err := readSource(source, request.Format)
	if err != nil {
		return compiler.NativeImportCatalog{}, err
	}
	defer clear(raw)
	return compiler.InspectNativePolicyImport(request, raw)
}

// Prepare reads the same preset again and validates the selected snapshot and
// mappings. It only returns an intent draft.
func Prepare(source Source, selection compiler.NativeImportCatalogSelection, base []byte) (compiler.NativeImportProposal, error) {
	raw, err := readSource(source, selection.Catalog.Format)
	if err != nil {
		return compiler.NativeImportProposal{}, err
	}
	defer clear(raw)
	return compiler.PrepareCatalogNativePolicyImport(selection, raw, base)
}

func readSource(source Source, format string) ([]byte, error) {
	switch source {
	case OpenWrtNetwork:
		if runtime.GOOS == "linux" && format == "uci-network.v1" {
			return readSourceFile("/etc/config/network")
		}
	case OpenWrtBIRD:
		if runtime.GOOS == "linux" && format == "bird-static.v1" {
			return readSourceFile("/etc/bird.conf")
		}
	case LinuxBIRD:
		if runtime.GOOS == "linux" && format == "bird-static.v1" {
			return readSourceFile("/etc/bird/bird.conf")
		}
	case OPNsenseFilter:
		if runtime.GOOS == "freebsd" && format == "opnsense-filter.v1" {
			return readSourceFile("/conf/config.xml")
		}
	}
	return nil, ErrSourceUnavailable
}

func readSourceFile(path string) ([]byte, error) {
	dir, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrSourceUnavailable
	}
	defer func() { _ = unix.Close(dir) }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(dir, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, ErrSourceUnavailable
		}
		_ = unix.Close(dir)
		dir = next
	}
	fd, err := unix.Openat(dir, parts[len(parts)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrSourceUnavailable
	}
	file := os.NewFile(uintptr(fd), "native policy data")
	defer file.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0022 != 0 || stat.Nlink != 1 ||
		(stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) || stat.Size <= 0 || stat.Size > compiler.MaxNativeImportBytes {
		return nil, ErrSourceUnavailable
	}
	before, err := file.Stat()
	if err != nil || before.Size() != stat.Size {
		return nil, ErrSourceUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, compiler.MaxNativeImportBytes+1))
	if err != nil || int64(len(raw)) != stat.Size {
		clear(raw)
		return nil, ErrSourceUnavailable
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		clear(raw)
		return nil, ErrSourceUnavailable
	}
	return raw, nil
}
