// Package inventory: read-only wg-portal peer display names.

package inventory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ErrWGPortalSource reports an unusable read-only wg-portal source.
var ErrWGPortalSource = errors.New("wg-portal name source is unavailable")

// WGPortalSource is the optional read-only wg-portal data source. The
// credentials file holds {"username": "...", "apiToken": "..."} and is read
// only from disk on the node; it never enters logs, reports or snapshots.
type WGPortalSource struct {
	BaseURL         string        `json:"baseUrl"`
	CredentialsFile string        `json:"credentialsFile"`
	Timeout         time.Duration `json:"timeout,omitempty"`
}

// WGPortalCredential is only ever held in memory for one request.
type WGPortalCredential struct {
	Username string `json:"username"`
	APIToken string `json:"apiToken"`
}

// peerNamesResponse decodes only the two public fields wg-portal exposes for
// a peer's identity and display name. Private and pre-shared keys are never
// decoded, so they cannot leak through this path.
type wgPortalPeer struct {
	Identifier  string `json:"Identifier"`
	DisplayName string `json:"DisplayName"`
}

const (
	wgPortalMaxBody     = 4 << 20
	wgPortalMaxPeers    = 4096
	wgPortalNameBytes   = 256
	wgPortalDefaultTime = 3 * time.Second
)

// FetchWGPortalPeerNames reads peer public keys and display names from a
// wg-portal REST endpoint. wg-portal serves its REST API under /api/v1 and
// authenticates with HTTP Basic using the user identifier and API token, as
// documented by the upstream project. The base URL is expected without the
// /api/v1 suffix.
func FetchWGPortalPeerNames(ctx context.Context, source WGPortalSource, credential WGPortalCredential,
	interfaces []string,
) (map[string]string, error) {
	if ctx == nil || credential.Username == "" || credential.APIToken == "" || len(interfaces) == 0 || len(interfaces) > 128 {
		return nil, ErrWGPortalSource
	}
	base, err := url.Parse(source.BaseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" ||
		base.RawQuery != "" || base.Fragment != "" || strings.TrimSuffix(base.Path, "/") != base.Path {
		return nil, ErrWGPortalSource
	}
	timeout := source.Timeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = wgPortalDefaultTime
	}
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{DisableKeepAlives: true}}
	names := make(map[string]string, 64)
	seen := make(map[string]bool, len(interfaces))
	for _, name := range interfaces {
		if !validWGPortalInterface(name) || seen[name] {
			return nil, ErrWGPortalSource
		}
		seen[name] = true
		peers, err := fetchWGPortalInterfacePeers(ctx, client, base, name, credential)
		if err != nil {
			return nil, err
		}
		for _, peer := range peers {
			display := sanitizeWGPortalName(peer.DisplayName)
			if display == "" || peer.Identifier == "" {
				continue
			}
			if existing, ok := names[peer.Identifier]; ok && existing != display {
				// Two different display names for one key stay unset; a
				// suggestion must never pick one arbitrarily.
				names[peer.Identifier] = ""
				continue
			}
			names[peer.Identifier] = display
		}
	}
	for key, value := range names {
		if value == "" {
			delete(names, key)
		}
	}
	return names, nil
}

func fetchWGPortalInterfacePeers(ctx context.Context, client *http.Client, base *url.URL, name string,
	credential WGPortalCredential,
) ([]wgPortalPeer, error) {
	endpoint := *base
	endpoint.Path = strings.TrimSuffix(base.Path, "/") + "/api/v1/peer/by-interface/" + url.PathEscape(name)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, ErrWGPortalSource
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Basic "+
		base64.StdEncoding.EncodeToString([]byte(credential.Username+":"+credential.APIToken)))
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWGPortalSource, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, ErrWGPortalSource
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, wgPortalMaxBody+1))
	if err != nil || len(raw) > wgPortalMaxBody {
		return nil, ErrWGPortalSource
	}
	var peers []wgPortalPeer
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	if decoder.Decode(&peers) != nil || decoder.Decode(new(any)) != io.EOF || len(peers) > wgPortalMaxPeers {
		return nil, ErrWGPortalSource
	}
	// The endpoint may also answer with a single object for one peer.
	if peers == nil {
		var single wgPortalPeer
		if json.Unmarshal(raw, &single) != nil || single.Identifier == "" {
			return nil, ErrWGPortalSource
		}
		peers = []wgPortalPeer{single}
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Identifier < peers[j].Identifier })
	return peers, nil
}

func validWGPortalInterface(name string) bool {
	return name != "" && len(name) <= 64 && strings.TrimSpace(name) == name &&
		!strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || r == '/' || r == '?' || r == '#' })
}

// sanitizeWGPortalName keeps the display name as a plain suggestion and drops
// anything that is not a short, single-line, printable string.
func sanitizeWGPortalName(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" || len(value) > wgPortalNameBytes || !utf8.ValidString(value) {
		return ""
	}
	if strings.ContainsFunc(value, func(r rune) bool { return unicode.IsControl(r) }) {
		return ""
	}
	return value
}

// ApplyWGPortalNames fills the suggested alias of WireGuard candidates. Only
// an unset native name is replaced; an existing name (for example a kernel
// comment) always wins. Discovery and identity never change.
func ApplyWGPortalNames(clients []ClientCandidate, names map[string]string) []ClientCandidate {
	if len(names) == 0 {
		return clients
	}
	for i := range clients {
		row := &clients[i]
		if row.Client.Kind != "wireguard" || row.Client.NativeName != "" {
			continue
		}
		if name := names[row.Client.LocalKey]; name != "" {
			row.Client.NativeName = name
		}
	}
	return clients
}
