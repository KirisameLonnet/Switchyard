package nodeenrollment

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

const PackagePath = "/node-install/"

type nodePackage struct {
	file *os.File
	size int64
	spec *v1.NodeEnrollmentPackage
}

type Packages struct {
	entries []nodePackage
	caPEM   string
}

func LoadPackages(dir, caPath string) (*Packages, error) {
	p := &Packages{}
	if caPath != "" {
		root, err := os.Open(caPath)
		if err != nil {
			return nil, err
		}
		raw, readErr := io.ReadAll(io.LimitReader(root, (48<<10)+1))
		_ = root.Close()
		if readErr != nil || len(raw) > 48<<10 || !x509.NewCertPool().AppendCertsFromPEM(raw) {
			return nil, errors.New("invalid controller installation trust bundle")
		}
		// The manifest publishes only PEM certificates. Refuse mixed key files.
		certs, err := publicCertificateBundle(raw)
		if err != nil {
			return nil, err
		}
		p.caPEM = certs
	}
	if dir == "" {
		return p, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	targets := []struct{ os, arch string }{
		{"linux", "amd64"}, {"linux", "arm64"}, {"linux", "arm"}, {"linux", "mips"}, {"linux", "mipsle"},
		{"linux", "mips64"}, {"linux", "mips64le"}, {"linux", "riscv64"}, {"linux", "386"},
		{"freebsd", "amd64"}, {"freebsd", "arm64"},
	}
	for _, target := range targets {
		name := "switchyard-" + target.os + "-" + target.arch
		f, err := root.Open(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			p.Close()
			return nil, err
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 160<<20 {
			_ = f.Close()
			p.Close()
			return nil, errors.New("invalid node installation binary")
		}
		hash := sha256.New()
		n, err := io.Copy(hash, io.NewSectionReader(f, 0, info.Size()))
		if err != nil || n != info.Size() {
			_ = f.Close()
			p.Close()
			return nil, errors.New("cannot read node installation binary")
		}
		digest := hex.EncodeToString(hash.Sum(nil))
		p.entries = append(p.entries, nodePackage{file: f, size: n, spec: &v1.NodeEnrollmentPackage{
			Os: target.os, Architecture: target.arch, Path: PackagePath + digest + "/" + name, Sha256: digest,
		}})
	}
	return p, nil
}

func publicCertificateBundle(raw []byte) (string, error) {
	var clean []byte
	for raw = bytes.TrimSpace(raw); len(raw) > 0; raw = bytes.TrimSpace(raw) {
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return "", errors.New("installation trust bundle must contain only public certificates")
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return "", errors.New("invalid installation certificate")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", errors.New("invalid installation certificate")
		}
		clean = append(clean, pem.EncodeToMemory(block)...)
		raw = rest
	}
	return string(clean), nil
}

func (p *Packages) Close() {
	if p != nil {
		for _, entry := range p.entries {
			_ = entry.file.Close()
		}
	}
}

func (p *Packages) forPlatform(platform domain.NodeEnrollmentPlatform) []*v1.NodeEnrollmentPackage {
	var list []*v1.NodeEnrollmentPackage
	if p == nil {
		return nil
	}
	for _, entry := range p.entries {
		if (platform == domain.NodeEnrollmentOPNsense) == (entry.spec.Os == "freebsd") {
			list = append(list, entry.spec)
		}
	}
	return list
}

func (p *Packages) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery == "" {
		for _, entry := range p.entries {
			if r.URL.EscapedPath() == entry.spec.Path {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				http.ServeContent(w, r, path.Base(entry.spec.Path), time.Time{}, io.NewSectionReader(entry.file, 0, entry.size))
				return
			}
		}
	}
	http.NotFound(w, r)
}
