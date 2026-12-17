package takeoverbundle

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Mapping is the local-only table from original value to placeholder. It never
// records secrets: a secret becomes a salted-hash placeholder that cannot be
// reversed from the table. The file must stay out of the repository.
type Mapping struct {
	Version int               `json:"version"`
	Salt    string            `json:"salt"`
	IPv4    map[string]string `json:"ipv4"`
	IPv6    map[string]string `json:"ipv6"`
	MAC     map[string]string `json:"mac"`
	WGKey   map[string]string `json:"wgKey"`
	Term    map[string]string `json:"term"`
}

// NewMapping returns an empty mapping with a fresh random salt.
func NewMapping() (*Mapping, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return emptyMapping(hex.EncodeToString(salt)), nil
}

func emptyMapping(salt string) *Mapping {
	return &Mapping{Version: 1, Salt: salt, IPv4: map[string]string{}, IPv6: map[string]string{},
		MAC: map[string]string{}, WGKey: map[string]string{}, Term: map[string]string{}}
}

// LoadMapping decodes a mapping written by an earlier run so placeholders stay
// stable across bundles.
func LoadMapping(data []byte) (*Mapping, error) {
	var m Mapping
	if err := json.Unmarshal(data, &m); err != nil || m.Version != 1 || m.Salt == "" {
		return nil, fmt.Errorf("%w: unreadable mapping", ErrBundle)
	}
	for _, table := range []*map[string]string{&m.IPv4, &m.IPv6, &m.MAC, &m.WGKey, &m.Term} {
		if *table == nil {
			*table = map[string]string{}
		}
	}
	return &m, nil
}

// Encode returns the mapping as indented JSON for the local-only file.
func (m *Mapping) Encode() ([]byte, error) { return json.MarshalIndent(m, "", "  ") }

// Report counts what one redaction run replaced; it never contains originals.
type Report struct {
	DroppedFiles []string       `json:"droppedFiles"`
	Replaced     map[string]int `json:"replaced"`
}

// Redactor rewrites bundle text. Terms are literal names (a domain or a
// hostname) the operator wants masked; they are supplied at run time because
// the repository must not carry real names.
type Redactor struct {
	Map   *Mapping
	Terms []string

	termRes []*regexp.Regexp
	report  Report
}

// DeniedFile reports a bundle file name that must not survive redaction even
// if an exporter captured it by mistake.
func DeniedFile(name string) bool {
	lower := strings.ToLower(name)
	for _, pattern := range []string{"*private*", "*secret*", "*.key", "*.pem", "*.p12", "*shadow*", "*passwd*",
		"*id_rsa*", "*id_ed25519*", "*credential*", "*config.xml", "*subscription*", "*.lkcf", "*wgcf-account*"} {
		if ok, _ := path.Match(pattern, lower); ok {
			return true
		}
		if ok, _ := path.Match(pattern, path.Base(lower)); ok {
			return true
		}
	}
	return false
}

const secretKey = `(?:private[-_ ]?key|preshared[-_ ]?key|pre-shared[-_ ]?key|psk|passwd|password|secret|token|auth[-_ ]?key|authkey|api[-_ ]?key|credential|uuid|cookie|bearer|subscription|sub_url)`

var (
	reMAC      = regexp.MustCompile(`(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}`)
	reWGKey    = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)
	reIPv4     = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}(?:/(\d{1,2}))?`)
	reIPv6     = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:/(\d{1,3}))?`)
	reUserURL  = regexp.MustCompile(`(://)[^/@\s"']+@`)
	reQuery    = regexp.MustCompile(`(?i)([?&](?:token|key|secret|password|passwd|sig|signature|auth|apikey|api_key|access_token)=)[^&\s"']+`)
	reSecretKV = regexp.MustCompile(`(?i)(["']?[A-Za-z0-9_.-]*` + secretKey + `[A-Za-z0-9_.-]*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}\]]+)`)
	reSecretWS = regexp.MustCompile(`(?i)(\b` + secretKey + `\s+)("[^"]*"|'[^']*')`)
)

// Redact returns a redacted copy of the bundle. The top directory name is
// regenerated from the role and timestamp so it no longer carries the device's
// host name; that host name is also masked everywhere it appears.
func (r *Redactor) Redact(in *Bundle) (*Bundle, Report, error) {
	if r.Map == nil {
		return nil, Report{}, ErrBundle
	}
	r.report = Report{Replaced: map[string]int{}}
	r.termRes = nil
	terms := append([]string{}, r.Terms...)
	if host := hostFromBase(in.Base, in.Role()); host != "" {
		terms = append(terms, host)
	}
	sort.Slice(terms, func(i, j int) bool { return len(terms[i]) > len(terms[j]) })
	for _, term := range terms {
		if term == "" {
			continue
		}
		pattern := `(?i)(?:[A-Za-z0-9-]+\.)*` + regexp.QuoteMeta(term)
		if !strings.Contains(term, ".") {
			pattern = `(?i)\b` + regexp.QuoteMeta(term) + `\b`
		}
		r.termRes = append(r.termRes, regexp.MustCompile(pattern))
	}
	out := &Bundle{Files: map[string][]byte{}, ModTime: in.ModTime, Base: redactedBase(in.Base, in.Role())}
	for name, content := range in.Files {
		if DeniedFile(name) {
			r.report.DroppedFiles = append(r.report.DroppedFiles, name)
			continue
		}
		out.Files[name] = []byte(r.text(string(content)))
	}
	sort.Strings(r.report.DroppedFiles)
	return out, r.report, nil
}

// hostFromBase extracts the host name an exporter put into the directory name
// swy-export-<role>-<host>-<stamp>.
func hostFromBase(base, role string) string {
	prefix := "swy-export-" + role + "-"
	if role == "" || !strings.HasPrefix(base, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(base, prefix)
	if i := strings.LastIndex(rest, "-"); i > 0 {
		return rest[:i]
	}
	return ""
}

func redactedBase(base, role string) string {
	stamp := base
	if i := strings.LastIndex(base, "-"); i >= 0 {
		stamp = base[i+1:]
	}
	if role == "" {
		role = "unknown"
	}
	return "swy-export-" + role + "-redacted-" + stamp
}

func (r *Redactor) count(kind string) { r.report.Replaced[kind]++ }

func (r *Redactor) secret(value string) string {
	sum := sha256.Sum256([]byte(r.Map.Salt + "\x00" + value))
	return "<SECRET:" + hex.EncodeToString(sum[:4]) + ">"
}

func (r *Redactor) text(s string) string {
	s = reSecretKV.ReplaceAllStringFunc(s, func(match string) string {
		sub := reSecretKV.FindStringSubmatch(match)
		return r.replaceSecret(sub[1], sub[2])
	})
	s = reSecretWS.ReplaceAllStringFunc(s, func(match string) string {
		sub := reSecretWS.FindStringSubmatch(match)
		return r.replaceSecret(sub[1], sub[2])
	})
	s = reUserURL.ReplaceAllStringFunc(s, func(string) string { r.count("url-userinfo"); return "://<REDACTED>@" })
	s = reQuery.ReplaceAllStringFunc(s, func(match string) string {
		sub := reQuery.FindStringSubmatch(match)
		r.count("url-query-secret")
		return sub[1] + r.secret(match[len(sub[1]):])
	})
	for _, re := range r.termRes {
		s = re.ReplaceAllStringFunc(s, r.term)
	}
	s = replaceBounded(s, reMAC, isHexOrColon, isHexOrColon, func(_ []string, v string) string { return r.mac(v) })
	s = replaceBounded(s, reWGKey, isBase64, isBase64, func(_ []string, v string) string { return r.wgKey(v) })
	s = replaceBounded(s, reIPv6, isAddrChar, isAddrChar, func(sub []string, v string) string {
		host, length := splitLength(v)
		return r.ipv6(host, length)
	})
	s = replaceBounded(s, reIPv4, isDigitOrDot, isDigitOrDot, func(sub []string, v string) string {
		host, length := splitLength(v)
		return r.ipv4(host, length)
	})
	return s
}

func isHexOrColon(c byte) bool {
	return c == ':' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
func isBase64(c byte) bool {
	return c == '+' || c == '/' || c == '=' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
func isAddrChar(c byte) bool { return isHexOrColon(c) || c == '.' }
func isDigitOrDot(c byte) bool {
	return c == '.' || (c >= '0' && c <= '9')
}

func splitLength(v string) (string, string) {
	if host, length, ok := strings.Cut(v, "/"); ok {
		return host, length
	}
	return v, ""
}

// replaceBounded replaces regexp matches whose neighbouring characters are not
// part of a longer token, so a version string or a longer identifier is not
// mistaken for an address.
func replaceBounded(s string, re *regexp.Regexp, before, after func(byte) bool, fn func([]string, string) string) string {
	var out strings.Builder
	last := 0
	for _, loc := range re.FindAllStringSubmatchIndex(s, -1) {
		start, end := loc[0], loc[1]
		if start > 0 && before(s[start-1]) {
			continue
		}
		if end < len(s) && after(s[end]) {
			// A trailing dot is sentence punctuation unless a digit follows it.
			if !(s[end] == '.' && (end+1 >= len(s) || !isDigitOrDot(s[end+1]))) {
				continue
			}
		}
		sub := make([]string, len(loc)/2)
		for i := range sub {
			if loc[2*i] >= 0 {
				sub[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		out.WriteString(s[last:start])
		out.WriteString(fn(sub, s[start:end]))
		last = end
	}
	out.WriteString(s[last:])
	return out.String()
}

func (r *Redactor) replaceSecret(prefix, value string) string {
	bare := strings.Trim(value, `"'`)
	if bare == "<REDACTED>" || strings.HasPrefix(bare, "<SECRET:") || bare == "" {
		return prefix + value
	}
	r.count("secret")
	quote := ""
	if value != bare {
		quote = value[:1]
	}
	return prefix + quote + r.secret(bare) + quote
}

func (r *Redactor) term(match string) string {
	key := strings.ToLower(match)
	if placeholder, ok := r.Map.Term[key]; ok {
		return placeholder
	}
	n := len(r.Map.Term) + 1
	placeholder := fmt.Sprintf("term-%d", n)
	if strings.Contains(match, ".") {
		placeholder = fmt.Sprintf("d%d.example.invalid", n)
	}
	r.Map.Term[key] = placeholder
	r.count("term")
	return placeholder
}

func (r *Redactor) mac(value string) string {
	key := strings.ToLower(value)
	if key == "ff:ff:ff:ff:ff:ff" || key == "00:00:00:00:00:00" {
		return value
	}
	if placeholder, ok := r.Map.MAC[key]; ok {
		return placeholder
	}
	n := len(r.Map.MAC) + 1
	placeholder := fmt.Sprintf("02:00:00:00:%02x:%02x", n>>8&0xff, n&0xff)
	r.Map.MAC[key] = placeholder
	r.count("mac")
	return placeholder
}

func (r *Redactor) wgKey(value string) string {
	if placeholder, ok := r.Map.WGKey[value]; ok {
		return placeholder
	}
	placeholder := fmt.Sprintf("<WGKEY-%d>", len(r.Map.WGKey)+1)
	r.Map.WGKey[value] = placeholder
	r.count("wgkey")
	return placeholder
}

var reservedV4 = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("0.0.0.0/8"),
}

// publicV4 reports whether an address identifies a real network location.
// Private, CGNAT, loopback, link-local, multicast, documentation and reserved
// space, plus the benchmark range 198.18.0.0/15 that placeholders use, are kept
// so the routing structure stays readable.
func publicV4(addr netip.Addr) bool {
	if !addr.Is4() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, block := range reservedV4 {
		if block.Contains(addr) {
			return false
		}
	}
	return true
}

func (r *Redactor) ipv4(text, length string) string {
	addr, err := netip.ParseAddr(text)
	if err != nil || !publicV4(addr) {
		return withLength(text, length)
	}
	if length != "" {
		// A network prefix (host bits zero, shorter than /32) is an aggregate,
		// not a host; keeping it leaves route tables comparable.
		if prefix, err := netip.ParsePrefix(text + "/" + length); err == nil && prefix.Bits() < 32 && prefix.Masked() == prefix {
			return text + "/" + length
		}
	}
	if placeholder, ok := r.Map.IPv4[text]; ok {
		return withLength(placeholder, length)
	}
	n := len(r.Map.IPv4) + 1
	placeholder := fmt.Sprintf("198.%d.%d.%d", 18+(n>>16&1), n>>8&0xff, n&0xff)
	r.Map.IPv4[text] = placeholder
	r.count("ipv4")
	return withLength(placeholder, length)
}

func (r *Redactor) ipv6(text, length string) string {
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsPrivate() ||
		netip.MustParsePrefix("2001:db8::/32").Contains(addr) {
		return withLength(text, length)
	}
	if length != "" {
		if prefix, err := netip.ParsePrefix(text + "/" + length); err == nil && prefix.Bits() < 128 && prefix.Masked() == prefix {
			return text + "/" + length
		}
	}
	key := addr.String()
	if placeholder, ok := r.Map.IPv6[key]; ok {
		return withLength(placeholder, length)
	}
	n := len(r.Map.IPv6) + 1
	placeholder := fmt.Sprintf("2001:db8:ffff::%x", n)
	r.Map.IPv6[key] = placeholder
	r.count("ipv6")
	return withLength(placeholder, length)
}

func withLength(text, length string) string {
	if length == "" {
		return text
	}
	return text + "/" + length
}
