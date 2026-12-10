package rulesource

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// IPImport pins the identity of one cidr-list.v1 source. UpstreamVersion and
// ImportedAt are chosen by the caller; an empty digest binds the exact bytes
// observed by this decode.
type IPImport struct {
	TenantID        string
	SourceID        string
	GroupID         string
	Format          string
	UpstreamVersion string
	ImportedAt      string
	UpstreamDigest  string
}

// Decode reads a bounded upload and normalizes it through the compiler. The
// same path serves local files and fetched bodies.
func (i IPImport) Decode(upload io.Reader) (domain.IPRuleSourceVersion, error) {
	var empty domain.IPRuleSourceVersion
	if upload == nil {
		return empty, ErrSourceSize
	}
	raw, err := readSource(upload)
	if err != nil {
		return empty, err
	}
	return i.decode(raw)
}

// FetchIP obtains one complete cidr-list.v1 source from an approved HTTPS
// origin. Origin, redirect, size, compression and SSRF limits are shared with
// the DNS source fetcher.
func (f *HTTPSFetcher) FetchIP(ctx context.Context, rawURL string, spec IPImport) (domain.IPRuleSourceVersion, error) {
	raw, err := f.fetch(ctx, rawURL)
	if err != nil {
		return domain.IPRuleSourceVersion{}, err
	}
	return spec.decode(raw)
}

func (i IPImport) decode(raw []byte) (domain.IPRuleSourceVersion, error) {
	if i.Format != compiler.IPRuleSourceFormat {
		return domain.IPRuleSourceVersion{}, errors.New("unsupported rule-source format")
	}
	if emptyRuleSourceList(raw) {
		return domain.IPRuleSourceVersion{}, ErrSourceEmpty
	}
	if i.UpstreamDigest == "" {
		digest := sha256.Sum256(raw)
		i.UpstreamDigest = hex.EncodeToString(digest[:])
	}
	return compiler.NormalizeIPRuleSource(i.TenantID, domain.IPRuleSourceVersion{
		SourceID: i.SourceID, GroupID: i.GroupID, Format: i.Format, UpstreamVersion: i.UpstreamVersion,
		UpstreamDigest: i.UpstreamDigest, ImportedAt: i.ImportedAt,
	}, raw)
}

// emptyRuleSourceList reports a body with no address line, so a download that
// contains only comments or whitespace is treated as empty rather than as a
// format change.
func emptyRuleSourceList(raw []byte) bool {
	for _, line := range strings.Split(strings.TrimPrefix(string(raw), "\ufeff"), "\n") {
		value, _, _ := strings.Cut(line, "#")
		if strings.TrimSpace(value) != "" {
			return false
		}
	}
	return true
}
