package rulesource

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/compiler"
)

// newIPSourceFixture reuses the same checked-address dial override as the DNS
// source fixture: the client still verifies the TLS hostname, but dials the
// local test listener instead of the approved public address.
func newIPSourceFixture(t *testing.T, handler http.Handler) (*HTTPSFetcher, *httptest.Server) {
	t.Helper()
	upstream := httptest.NewTLSServer(handler)
	t.Cleanup(upstream.Close)
	if err := upstream.Certificate().VerifyHostname("example.com"); err != nil {
		t.Fatalf("fixture certificate hostname: %v", err)
	}
	fetcher, err := NewHTTPSFetcher([]string{"example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fetcher.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	dialer := new(net.Dialer)
	fetcher.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "8.8.8.8:443" {
			return nil, ErrSourceOrigin
		}
		return dialer.DialContext(ctx, network, upstream.Listener.Addr().String())
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(upstream.Certificate())
	fetcher.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = trusted
	return fetcher, upstream
}

func ipImport() IPImport {
	return IPImport{TenantID: "tenant", SourceID: "chnroutes", GroupID: "chnroutes-group",
		Format: compiler.IPRuleSourceFormat, UpstreamVersion: "refresh-1", ImportedAt: "2026-12-10T00:00:00Z"}
}

func TestFetchIPNormalizesHTTPSList(t *testing.T) {
	fetcher, _ := newIPSourceFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("# chnroutes\n1.0.1.0/24\n2001:db8:4::/64\n1.0.1.0/24\n"))
	}))
	source, err := fetcher.FetchIP(t.Context(), "https://example.com/chnroutes.txt", ipImport())
	if err != nil {
		t.Fatal(err)
	}
	if source.SourceID != "chnroutes" || source.GroupID != "chnroutes-group" || len(source.Prefixes) != 2 ||
		source.Prefixes[0] != netip.MustParsePrefix("1.0.1.0/24") || len(source.UpstreamDigest) != 64 || source.ImportedAt != "2026-12-10T00:00:00Z" {
		t.Fatalf("fetched source: %+v", source)
	}
}

func TestFetchIPRejectsEmptyBody(t *testing.T) {
	fetcher, _ := newIPSourceFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if _, err := fetcher.FetchIP(t.Context(), "https://example.com/empty.txt", ipImport()); !errors.Is(err, ErrSourceEmpty) {
		t.Fatalf("empty download was not distinguished: %v", err)
	}
}

func TestFetchIPRejectsMalformedAndOversizedBodies(t *testing.T) {
	bodies := map[string]string{
		"malformed": "1.0.1.0/24\nnot-an-address\n",
		"oversized": strings.Repeat("198.51.100.0/24\n", compiler.MaxIPRuleSourceBytes/16+2),
	}
	for name, body := range bodies {
		fetcher, _ := newIPSourceFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		if _, err := fetcher.FetchIP(t.Context(), "https://example.com/list.txt", ipImport()); err == nil || errors.Is(err, ErrSourceEmpty) {
			t.Fatalf("%s body accepted: %v", name, err)
		}
	}
}

func TestFetchIPReportsNetworkFailure(t *testing.T) {
	fetcher, upstream := newIPSourceFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	if _, err := fetcher.FetchIP(t.Context(), "https://example.com/list.txt", ipImport()); !errors.Is(err, ErrSourceFetch) {
		t.Fatalf("HTTP failure not reported: %v", err)
	}
	upstream.Close()
	if _, err := fetcher.FetchIP(t.Context(), "https://example.com/list.txt", ipImport()); err == nil {
		t.Fatal("closed upstream accepted")
	}
}
