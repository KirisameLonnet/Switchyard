package rulesource

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestRuleSourceUploadBindsSignatureToTenantAndPinnedBody(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("suffix:example.org\n!exact:private.example.org\n")
	hash := sha256.Sum256(raw)
	request := DNSImport{TenantID: "tenant", Pin: domain.DNSDomainSourcePin{SourceID: "catalog", Format: compiler.DNSDomainListFormat,
		UpstreamVersion: "release-4", UpstreamDigest: hex.EncodeToString(hash[:])}, Signer: pub}
	request.Signature = ed25519.Sign(private, request.SignatureMessage())
	result, err := request.Decode(bytes.NewReader(raw))
	if err != nil || len(result.Include) != 1 || len(result.Exclude) != 1 || result.TenantID != request.TenantID {
		t.Fatalf("DNS source was not decoded: %#v, %v", result, err)
	}
	if _, err := request.Decode(strings.NewReader("other.example.org\n")); err == nil {
		t.Fatal("a changed source body passed the content pin")
	}
	request.TenantID = "other-tenant"
	if _, err := request.Decode(bytes.NewReader(raw)); !errors.Is(err, ErrInvalidSourceSignature) {
		t.Fatalf("cross-tenant signature accepted: %v", err)
	}
}

func TestRuleSourceHTTPSPinningAndRedirects(t *testing.T) {
	fetcher, err := NewHTTPSFetcher([]string{"assets.example.org", "other.example.org"}, []netip.Prefix{netip.MustParsePrefix("8.8.4.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	request := func(rawURL string) *http.Request {
		t.Helper()
		r, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	original := request("https://Assets.Example.org.:443/v1")
	if !fetcher.approveURL(original.URL) || original.URL.Host != "assets.example.org" {
		t.Fatalf("approved hostname was not normalized: %s", original.URL.Host)
	}
	for _, rawURL := range []string{"http://assets.example.org/file", "https://assets.example.org:8443/file", "https://user@assets.example.org/file",
		"https://assets.example.org.attacker.example/file", "https://127.0.0.1/file", "https://[::1]/file", "https://assets.example.org/file#secret"} {
		if fetcher.approveURL(request(rawURL).URL) {
			t.Fatalf("origin bypass allowed: %s", rawURL)
		}
	}
	if err := fetcher.redirect(request("https://assets.example.org/v2"), []*http.Request{original}); err != nil {
		t.Fatal(err)
	}
	if err := fetcher.redirect(request("https://other.example.org/v2"), []*http.Request{original}); !errors.Is(err, ErrSourceOrigin) {
		t.Fatalf("cross-origin redirect accepted: %v", err)
	}
	lookupAddrs := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	fetcher.lookup = func(_ context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip" || name != "assets.example.org." {
			t.Fatalf("unexpected DNS lookup: %s, %s", network, name)
		}
		return lookupAddrs, nil
	}
	dialed := false
	fetcher.dial = func(_ context.Context, _ string, address string) (net.Conn, error) {
		dialed = true
		if address != "8.8.8.8:443" {
			t.Fatalf("did not dial the checked IP: %s", address)
		}
		return nil, io.EOF
	}
	if _, err := fetcher.dialContext(context.Background(), "tcp", "assets.example.org:443"); !dialed || !errors.Is(err, ErrSourceFetch) {
		t.Fatalf("approved HTTPS connection was not attempted by IP: %v", err)
	}
	dialed = false
	for _, address := range []string{"169.254.169.254", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "100.100.100.200", "10.0.0.1", "8.8.4.4"} {
		lookupAddrs = []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(address)}
		if _, err := fetcher.dialContext(context.Background(), "tcp", "assets.example.org:443"); !errors.Is(err, ErrSourceOrigin) || dialed {
			t.Fatalf("unsafe DNS answer %s allowed a connection: %v", address, err)
		}
	}
}

func TestRuleSourceHTTPSFetchValidatesHostAndDecodesContent(t *testing.T) {
	feed := "suffix:Example.org\n!exact:private.example.org\n"
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" {
			t.Errorf("unexpected upstream host: %s", r.Host)
			http.Error(w, "unauthorized origin", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/origin" {
			http.Redirect(w, r, "/feed", http.StatusFound)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		compressed := gzip.NewWriter(w)
		_, _ = io.WriteString(compressed, feed)
		_ = compressed.Close()
	}))
	defer upstream.Close()
	if err := upstream.Certificate().VerifyHostname("example.com"); err != nil {
		t.Fatalf("fixture certificate hostname: %v", err)
	}
	fetcher, err := NewHTTPSFetcher([]string{"example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const approvedAddress = "8.8.8.8"
	fetcher.lookup = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(approvedAddress)}, nil
	}
	dialer := new(net.Dialer)
	fetcher.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != approvedAddress+":443" {
			return nil, ErrSourceOrigin
		}
		return dialer.DialContext(ctx, network, upstream.Listener.Addr().String())
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(upstream.Certificate())
	fetcher.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = trusted
	input := DNSImport{TenantID: "tenant", Pin: domain.DNSDomainSourcePin{SourceID: "url-feed", UpstreamVersion: "v1", Format: compiler.DNSDomainListFormat}}
	result, err := fetcher.FetchDNS(t.Context(), "https://example.com/origin", input)
	digest := sha256.Sum256([]byte(feed))
	if err != nil || result.Pin.UpstreamDigest != hex.EncodeToString(digest[:]) || len(result.Include) != 1 || result.Include[0].Name != "example.org" || len(result.Exclude) != 1 {
		t.Fatalf("authorized HTTPS source decode: %#v, %v", result, err)
	}
}

func TestRuleSourceGzipRejectsInvalidAndExcessiveExpansion(t *testing.T) {
	compress := func(raw []byte) []byte {
		t.Helper()
		var buf bytes.Buffer
		writer := gzip.NewWriter(&buf)
		if _, err := writer.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	read := func(raw []byte) ([]byte, error) {
		return readHTTPSBody(&http.Response{Body: io.NopCloser(bytes.NewReader(raw)), Header: http.Header{"Content-Encoding": []string{"gzip"}}, ContentLength: int64(len(raw))})
	}
	want := []byte("example.org\n")
	compressed := compress(want)
	if got, err := read(compressed); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("gzip source not decoded: %v", err)
	}
	for _, raw := range [][]byte{compressed[:len(compressed)-1], compress(bytes.Repeat(want, 10000))} {
		if _, err := read(raw); !errors.Is(err, ErrSourceSize) {
			t.Fatalf("unbounded or invalid gzip was accepted: %v", err)
		}
	}
}
