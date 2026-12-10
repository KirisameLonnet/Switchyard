//go:build linux || freebsd

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"

	"golang.org/x/sys/unix"

	"switchyard/internal/inventory"
)

const maxWGPortalCredentialBytes = 4 << 10

// readWGPortalCredential loads the read-only wg-portal credentials from a
// private regular file. The bytes are cleared after decoding and are never
// logged, reported or persisted.
func readWGPortalCredential(path string) (inventory.WGPortalCredential, error) {
	var credential inventory.WGPortalCredential
	if path == "" {
		return credential, inventory.ErrWGPortalSource
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return credential, inventory.ErrWGPortalSource
	}
	file := os.NewFile(uintptr(fd), "wg-portal-credential")
	if file == nil {
		_ = unix.Close(fd)
		return credential, inventory.ErrWGPortalSource
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Size() == 0 || info.Size() > maxWGPortalCredentialBytes {
		return credential, inventory.ErrWGPortalSource
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxWGPortalCredentialBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxWGPortalCredentialBytes {
		clear(raw)
		return credential, inventory.ErrWGPortalSource
	}
	defer clear(raw)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&credential) != nil || decoder.Decode(new(any)) != io.EOF ||
		credential.Username == "" || credential.APIToken == "" {
		credential = inventory.WGPortalCredential{}
		return credential, inventory.ErrWGPortalSource
	}
	return credential, nil
}

// applyWGPortalNames adds suggested aliases to discovered WireGuard clients.
// Any failure only omits the suggestion; discovery, identity and native state
// are never affected, and nothing is written back to wg-portal. The caller
// ignores the error, so a missing or unreachable source never fails the
// inventory report.
func applyWGPortalNames(ctx context.Context, source *inventory.WGPortalSource, census *NativeClientCensus) error {
	if source == nil || census == nil || len(census.Clients) == 0 || source.CredentialsFile == "" {
		return nil
	}
	interfaces, ok := wgPortalInterfaces(census.Clients)
	if !ok {
		return errors.New("wg-portal interface selection is ambiguous")
	}
	credential, err := readWGPortalCredential(source.CredentialsFile)
	if err != nil {
		return err
	}
	names, err := inventory.FetchWGPortalPeerNames(ctx, *source, credential, interfaces)
	if err != nil {
		return err
	}
	census.Clients = inventory.ApplyWGPortalNames(census.Clients, names)
	return nil
}

func wgPortalInterfaces(clients []inventory.ClientCandidate) ([]string, bool) {
	seen := map[string]bool{}
	for _, row := range clients {
		if row.Client.Kind != "wireguard" {
			continue
		}
		if row.Interface == "" || seen[row.Interface] {
			continue
		}
		seen[row.Interface] = true
	}
	if len(seen) == 0 {
		return nil, false
	}
	return sortedKeys(seen), len(seen) <= 128
}

func sortedKeys(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
