//go:build linux

package openwrt

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"

	"switchyard/internal/domain"
)

// InventoryInterface describes a native netifd logical interface. Configuration
// keys remain distinct from kernel names and are not authentication identities.
type InventoryInterface struct {
	Name            string                       `json:"nativeName"`
	ConfigurationID string                       `json:"nativeConfigId,omitempty"`
	Description     string                       `json:"nativeDescription"`
	Runtime         *NetworkInterface            `json:"runtime,omitempty"`
	DefaultRoutes   []domain.InventoryEgressPath `json:"defaultRoutes,omitempty"`
}

type NativeInventory struct {
	SchemaVersion       string               `json:"schemaVersion"`
	Distribution        string               `json:"distribution"`
	Version             string               `json:"version"`
	Revision            string               `json:"revision"`
	NetworkConfigDigest string               `json:"networkConfigSha256"`
	Interfaces          []InventoryInterface `json:"interfaces"`
}

// ReadInventory reads committed UCI declarations and actual netifd state,
// without inspecting or changing firewall rules or starting network services.
func ReadInventory(ctx context.Context) (NativeInventory, error) {
	var empty NativeInventory
	if ctx == nil {
		return empty, ErrObservation
	}
	if _, err := os.Lstat("/etc/openwrt_release"); err != nil {
		return empty, ErrPlatform
	}
	release, err := readInventorySupportedRelease(ctx)
	if err != nil {
		return empty, err
	}
	before, err := readUCIDigest(ctx, "network")
	if err != nil {
		return empty, err
	}
	declarations, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"network"}`)
	if err != nil {
		return empty, err
	}
	raw, err := nativeQuery(ctx, "/bin/ubus", "call", "network.interface", "dump")
	if err != nil {
		return empty, err
	}
	interfaces, err := parseInventoryInterfaces(declarations, raw)
	if err != nil {
		return empty, err
	}
	after, err := readUCIDigest(ctx, "network")
	if err != nil {
		return empty, err
	}
	if before != after {
		return empty, ErrObservationRace
	}
	return NativeInventory{SchemaVersion: "switchyard.openwrt-inventory.v1", Distribution: release.Distribution, Version: release.Version, Revision: release.Revision, NetworkConfigDigest: after, Interfaces: interfaces}, nil
}

// Discovery uses the same exact distribution/build boundary as native reads.
func readInventorySupportedRelease(ctx context.Context) (boardRelease, error) {
	var system struct {
		Release boardRelease `json:"release"`
	}
	board, err := nativeQuery(ctx, "/bin/ubus", "call", "system", "board")
	if err != nil || json.Unmarshal(board, &system) != nil {
		return boardRelease{}, ErrObservation
	}
	v := system.Release
	if !supportedNativeRelease(v) {
		return boardRelease{}, unsupportedNativeRelease(v)
	}
	return v, nil
}

func parseInventoryInterfaces(declarations, status []byte) ([]InventoryInterface, error) {
	var reply struct {
		Values map[string]map[string]json.RawMessage `json:"values"`
	}
	if json.Unmarshal(declarations, &reply) != nil || reply.Values == nil || len(reply.Values) > 4096 {
		return nil, ErrObservation
	}
	live, err := parseInterfaces(status)
	if err != nil {
		return nil, err
	}
	byName := map[string]*NetworkInterface{}
	for i := range live {
		byName[live[i].Section] = &live[i]
	}
	defaults := readNetifdInventoryDefaults(status, byName)
	seen := map[string]bool{}
	result := make([]InventoryInterface, 0, len(reply.Values))
	for name, row := range reply.Values {
		var declaredName, kind string
		if json.Unmarshal(row[".name"], &declaredName) != nil || name != declaredName || !nativeIdentifier(name) || json.Unmarshal(row[".type"], &kind) != nil || !nativeIdentifier(kind) {
			return nil, ErrObservation
		}
		if kind != "interface" {
			continue
		}
		var anonymous bool
		if string(row[".anonymous"]) != "true" && string(row[".anonymous"]) != "false" || json.Unmarshal(row[".anonymous"], &anonymous) != nil {
			return nil, ErrObservation
		}
		item := InventoryInterface{Name: name, Runtime: byName[name], DefaultRoutes: defaults[name]}
		if !anonymous {
			item.ConfigurationID = "network/" + name
		}
		if raw, exists := row["description"]; exists && (string(raw) == "null" || json.Unmarshal(raw, &item.Description) != nil) {
			return nil, ErrObservation
		}
		result = append(result, item)
		seen[name] = true
	}
	// Dynamic netifd interfaces have no committed UCI identity. Preserve their
	// native name and explicit runtime state without inventing a configuration.
	for i := range live {
		if seen[live[i].Section] {
			continue
		}
		if !live[i].Dynamic {
			return nil, ErrChanged
		}
		result = append(result, InventoryInterface{Name: live[i].Section, Runtime: &live[i], DefaultRoutes: defaults[live[i].Section]})
	}
	slices.SortFunc(result, func(a, b InventoryInterface) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}
