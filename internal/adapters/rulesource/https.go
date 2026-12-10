package rulesource

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"switchyard/internal/compiler"
)

const (
	maxSourceOriginHosts  = 64
	maxSourceURLBytes     = 2048
	maxResolvedHosts      = 16
	maxRedirects          = 3
	maxSourceGzipRatio    = 64
	maxSourceHeaders      = 64 << 10
	sourceResponseTimeout = 15 * time.Second
)

var (
	ErrSourceOrigin = errors.New("rule source URL or resolved address is outside approved HTTPS origins")
	ErrSourceSize   = errors.New("invalid or oversized rule source body")
	ErrSourceEmpty  = errors.New("rule source body is empty")
	ErrSourceFetch  = errors.New("could not retrieve rule source")
)

// HTTPSFetcher resolves and dials the approved hostname itself. HTTPS still
// verifies the original hostname. Proxy environment variables do not apply.
type HTTPSFetcher struct {
	hosts    map[string]struct{}
	excluded []netip.Prefix
	lookup   func(context.Context, string, string) ([]netip.Addr, error)
	dial     func(context.Context, string, string) (net.Conn, error)
	client   *http.Client
}

// NewHTTPSFetcher accepts hostnames from operator configuration. Exclusions
// can additionally cover an installation's protected public address ranges.
func NewHTTPSFetcher(hosts []string, excluded []netip.Prefix) (*HTTPSFetcher, error) {
	if len(hosts) > maxSourceOriginHosts || len(excluded) > 256 {
		return nil, ErrSourceOrigin
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	f := &HTTPSFetcher{hosts: make(map[string]struct{}, len(hosts)), lookup: net.DefaultResolver.LookupNetIP, dial: dialer.DialContext}
	for _, host := range hosts {
		name, err := compiler.NormalizeDNSName(host)
		if err != nil || !strings.Contains(name, ".") {
			return nil, ErrSourceOrigin
		}
		f.hosts[name] = struct{}{}
	}
	for _, prefix := range excluded {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			return nil, ErrSourceOrigin
		}
		f.excluded = append(f.excluded, prefix.Masked())
	}
	transport := &http.Transport{
		DialContext: f.dialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DisableCompression: true, DisableKeepAlives: true,
		TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: maxSourceHeaders,
	}
	f.client = &http.Client{Transport: transport, Timeout: sourceResponseTimeout, CheckRedirect: f.redirect}
	return f, nil
}

func (f *HTTPSFetcher) approveURL(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" || len(u.String()) > maxSourceURLBytes {
		return false
	}
	host := u.Hostname()
	name, err := compiler.NormalizeDNSName(host)
	_, found := f.hosts[name]
	if err != nil || !found || u.Host != host && u.Host != host+":443" {
		return false
	}
	u.Host = name
	return true
}

func (f *HTTPSFetcher) redirect(next *http.Request, via []*http.Request) error {
	if len(via) == 0 || len(via) > maxRedirects || !f.approveURL(next.URL) || next.URL.Hostname() != via[0].URL.Hostname() {
		return ErrSourceOrigin
	}
	return nil
}

func (f *HTTPSFetcher) fetch(ctx context.Context, rawURL string) ([]byte, error) {
	if f == nil || f.client == nil || ctx == nil || len(rawURL) > maxSourceURLBytes || strings.Contains(rawURL, "#") {
		return nil, ErrSourceOrigin
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil || !f.approveURL(request.URL) {
		return nil, ErrSourceOrigin
	}
	request.Header.Set("Accept-Encoding", "gzip, identity")
	response, err := f.client.Do(request)
	if err != nil {
		if errors.Is(err, ErrSourceOrigin) {
			return nil, ErrSourceOrigin
		}
		if canceled := ctx.Err(); canceled != nil {
			return nil, canceled
		}
		return nil, ErrSourceFetch
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Range") != "" {
		return nil, fmt.Errorf("%w: HTTP status %d", ErrSourceFetch, response.StatusCode)
	}
	return readHTTPSBody(response)
}

func (f *HTTPSFetcher) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	_, allowed := f.hosts[host]
	if err != nil || !allowed || port != "443" || network != "tcp" {
		return nil, ErrSourceOrigin
	}
	addresses, err := f.lookup(ctx, "ip", host+".")
	if err != nil {
		return nil, ErrSourceFetch
	}
	if len(addresses) == 0 || len(addresses) > maxResolvedHosts {
		return nil, ErrSourceOrigin
	}
	for _, address := range addresses {
		if !allowedSourceAddress(address.Unmap(), f.excluded) {
			return nil, ErrSourceOrigin
		}
	}
	for _, address := range addresses {
		conn, err := f.dial(ctx, network, net.JoinHostPort(address.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, ErrSourceFetch
}

// Reserved and transition destinations are unsuitable for an external rule
// source even when an address passes netip's unicast classification.
var excludedSourceRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

var globalSourceIPv6 = netip.MustParsePrefix("2000::/3")

func allowedSourceAddress(address netip.Addr, excluded []netip.Prefix) bool {
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.Zone() != "" || address.Is6() && !globalSourceIPv6.Contains(address) {
		return false
	}
	for _, prefix := range excludedSourceRanges {
		if prefix.Contains(address) {
			return false
		}
	}
	for _, prefix := range excluded {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func readHTTPSBody(response *http.Response) ([]byte, error) {
	if response.ContentLength > compiler.MaxIPRuleSourceBytes {
		return nil, ErrSourceSize
	}
	encoding := response.Header.Values("Content-Encoding")
	if len(encoding) > 1 || len(encoding) == 1 && !strings.EqualFold(encoding[0], "identity") && !strings.EqualFold(encoding[0], "gzip") {
		return nil, ErrSourceSize
	}
	raw, err := readSource(response.Body)
	if err != nil || len(encoding) == 0 || strings.EqualFold(encoding[0], "identity") {
		return raw, err
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, ErrSourceSize
	}
	defer reader.Close()
	limit := min(compiler.MaxIPRuleSourceBytes, maxSourceGzipRatio*len(raw))
	return readBoundedSource(reader, limit)
}

func readSource(reader io.Reader) ([]byte, error) {
	return readBoundedSource(reader, compiler.MaxIPRuleSourceBytes)
}

func readBoundedSource(reader io.Reader, limit int) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, ErrSourceSize
	}
	if len(raw) == 0 {
		return nil, ErrSourceEmpty
	}
	return raw, nil
}
