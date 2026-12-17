// Package takeoverbundle reads, redacts and rewrites the read-only export
// bundles produced by deploy/takeover-prep/export (icsm-1566). A bundle is one
// tar.gz holding a single top directory whose text files are command or file
// captures plus MANIFEST.txt. The package is pure: it never runs a command and
// never touches the network.
package takeoverbundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"
)

var ErrBundle = errors.New("invalid takeover bundle")

const (
	maxFileBytes   = 64 << 20
	maxBundleBytes = 256 << 20
	maxFiles       = 4096
)

// Bundle is an export bundle held in memory. Files is keyed by the path below
// the top directory, for example "ip/rule4.txt".
type Bundle struct {
	// Base is the top directory name inside the archive.
	Base  string
	Files map[string][]byte
	// ModTime is the archive's own timestamp, kept so a redacted copy is stable.
	ModTime time.Time
}

// Read parses a gzip-compressed tar bundle. Entries that escape the top
// directory, links and special files are rejected rather than skipped, so a
// malformed bundle cannot be half-trusted.
func Read(r io.Reader) (*Bundle, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	defer zr.Close()
	tr := tar.NewReader(io.LimitReader(zr, maxBundleBytes+1))
	bundle := &Bundle{Files: map[string][]byte{}}
	var total int64
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBundle, err)
		}
		name := path.Clean(header.Name)
		if name == "." || strings.HasPrefix(name, "/") || name == ".." || strings.HasPrefix(name, "../") {
			return nil, fmt.Errorf("%w: unsafe path %q", ErrBundle, header.Name)
		}
		parts := strings.SplitN(name, "/", 2)
		if bundle.Base == "" {
			bundle.Base = parts[0]
			bundle.ModTime = header.ModTime
		} else if parts[0] != bundle.Base {
			return nil, fmt.Errorf("%w: more than one top directory", ErrBundle)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return nil, fmt.Errorf("%w: %q is not a regular file", ErrBundle, header.Name)
		}
		if len(parts) != 2 || header.Size > maxFileBytes {
			return nil, fmt.Errorf("%w: bad entry %q", ErrBundle, header.Name)
		}
		var content bytes.Buffer
		if _, err := io.Copy(&content, io.LimitReader(tr, maxFileBytes+1)); err != nil || int64(content.Len()) > maxFileBytes {
			return nil, fmt.Errorf("%w: reading %q", ErrBundle, header.Name)
		}
		total += int64(content.Len())
		if total > maxBundleBytes || len(bundle.Files) >= maxFiles {
			return nil, fmt.Errorf("%w: bundle too large", ErrBundle)
		}
		bundle.Files[parts[1]] = content.Bytes()
	}
	if bundle.Base == "" || len(bundle.Files) == 0 {
		return nil, fmt.Errorf("%w: empty", ErrBundle)
	}
	return bundle, nil
}

// Write encodes the bundle as a deterministic tar.gz: sorted entries, fixed
// owner and mode, no gzip name or time.
func (b *Bundle) Write(w io.Writer) error {
	if b.Base == "" || strings.Contains(b.Base, "/") {
		return ErrBundle
	}
	zw := gzip.NewWriter(w)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(b.Files))
	for name := range b.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		content := b.Files[name]
		header := &tar.Header{Name: b.Base + "/" + name, Mode: 0o600, Size: int64(len(content)),
			ModTime: b.ModTime, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if _, err := tw.Write(content); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

// Role returns the role the exporter recorded in MANIFEST.txt, or "".
func (b *Bundle) Role() string {
	for _, line := range strings.Split(string(b.Files["MANIFEST.txt"]), "\n") {
		if rest, ok := strings.CutPrefix(line, "role="); ok {
			if fields := strings.Fields(rest); len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return ""
}

// Text returns a file as a string; ok is false when the bundle lacks it.
func (b *Bundle) Text(name string) (string, bool) {
	content, ok := b.Files[name]
	return string(content), ok
}
