//go:build switchyard_isolated_test

// Command copytestbinary copies only the pinned etcd test executable into a
// new private file. It is not a product binary installer.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxSize = 64 << 20
const pinned = "b185e71ff67f3f35661fea57967bca11225b3e6268288fccae0cf5d23aecf8c8"

var invalid = errors.New("invalid isolated etcd test binary")

func openSource(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, invalid
	}
	parts := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, invalid
		}
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, invalid
	}
	for i, part := range parts {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		next, e := unix.Openat(fd, part, flags, 0)
		_ = unix.Close(fd)
		if e != nil {
			return nil, invalid
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), "source"), nil
}
func copyBinary(source, destination string) error {
	if !filepath.IsAbs(destination) {
		return invalid
	}
	in, err := openSource(source)
	if err != nil {
		return invalid
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSize {
		return invalid
	}
	data, err := io.ReadAll(io.LimitReader(in, maxSize+1))
	if err != nil || len(data) > maxSize {
		return invalid
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != pinned {
		return invalid
	}
	// The caller must ensure that the destination's ancestors are trusted and
	// cannot be replaced; the script uses its own private 0700 directory.
	// O_EXCL protects only the final entry, including a preexisting symlink.
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return invalid
	}
	_, err = out.Write(data)
	closeErr := out.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(destination)
		return invalid
	}
	return nil
}
func main() {
	if len(os.Args) != 3 || copyBinary(os.Args[1], os.Args[2]) != nil {
		_, _ = os.Stderr.WriteString("isolated etcd source is missing or invalid\n")
		os.Exit(1)
	}
}
