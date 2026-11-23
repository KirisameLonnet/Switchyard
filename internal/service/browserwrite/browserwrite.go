// Package browserwrite provides a restricted HTTP boundary for browser writes.
// It does not authenticate users, authorize writes, or configure a server.
package browserwrite

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
)

var errInvalidConfiguration = errors.New("invalid browser write configuration")

// NewRestricted protects a POST-only browser endpoint served over direct TLS.
// origin is a trusted deployment value, never read from request headers. The
// caller must serve the matching HTTPS origin and apply authentication and
// authorization independently. Machine clients require a separate endpoint
// that does not accept browser cookies. The handler does not enable production
// authentication or provide an independently trusted recovery authority. It is
// not automatically installed on the release endpoint.
//
// Forwarding headers are ignored. TLS-terminating reverse proxies cannot use
// this handler over a plaintext backend connection. Code constructing the
// server and requests in the same process is part of the trusted boundary.
// Requests must include exactly one Sec-Fetch-Site: same-origin header; older
// browsers and privacy proxies that omit this header are rejected.
func NewRestricted(origin string, next http.Handler) (http.Handler, error) {
	host, ok := originHost(origin)
	if !ok || isNilHandler(next) {
		return nil, errInvalidConfiguration
	}
	protected := http.NewCrossOriginProtection().Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r == nil || r.Method != http.MethodPost {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		origins := r.Header.Values("Origin")
		sites := r.Header.Values("Sec-Fetch-Site")
		if r.TLS == nil || !r.TLS.HandshakeComplete || r.Host != host ||
			len(origins) != 1 || origins[0] != origin ||
			len(sites) != 1 || sites[0] != "same-origin" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		protected.ServeHTTP(w, r)
	}), nil
}

func isNilHandler(h http.Handler) bool {
	if h == nil {
		return true
	}
	v := reflect.ValueOf(h)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// originHost admits a conservative subset of canonical HTTPS origins. DNS
// names are limited to ASCII host labels with a letter-starting final label;
// IP literals use their canonical representation. This rejects ambiguous
// numeric hosts without attempting to implement the browser URL standard.
func originHost(origin string) (string, bool) {
	if len(origin) > 512 {
		return "", false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", false
	}
	name := u.Hostname()
	if name == "" || strings.ToLower(name) != name {
		return "", false
	}
	canonical := name
	if ip, err := netip.ParseAddr(name); err == nil {
		if ip.Zone() != "" || ip.Is4In6() || ip.String() != name {
			return "", false
		}
		if ip.Is6() {
			canonical = "[" + name + "]"
		}
	} else if !validDNSName(name) {
		return "", false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		// Browsers serialize the default HTTPS port without :443 in Origin.
		if err != nil || n == 0 || n == 443 || strconv.FormatUint(n, 10) != port {
			return "", false
		}
		canonical = net.JoinHostPort(name, port)
	}
	if u.Host != canonical || origin != "https://"+canonical {
		return "", false
	}
	return canonical, true
}

func validDNSName(name string) bool {
	if len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	last := labels[len(labels)-1]
	if len(last) == 0 || last[0] < 'a' || last[0] > 'z' {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range label {
			b := label[i]
			if !(b >= 'a' && b <= 'z') && !(b >= '0' && b <= '9') && b != '-' {
				return false
			}
		}
	}
	return true
}
