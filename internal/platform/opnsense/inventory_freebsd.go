//go:build freebsd

package opnsense

import (
	"context"
	"io"
	"net"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"switchyard/internal/domain"
)

type InventoryInterface struct {
	InventoryDeclaration
	AddressFamilies []string                     `json:"addressFamilies"`
	Link            string                       `json:"link"`
	MTU             uint32                       `json:"mtu"`
	EgressPaths     []domain.InventoryEgressPath `json:"egressPaths,omitempty"`
}

type NativeInventory struct {
	Version             string               `json:"version"`
	KernelVersion       string               `json:"kernelVersion"`
	BootID              string               `json:"bootId"`
	ConfigurationDigest string               `json:"configSha256"`
	Interfaces          []InventoryInterface `json:"interfaces"`
}

// ReadInventory supports the native root network domain only. No PF, FRR,
// configd mutation or platform service lifecycle is involved.
func ReadInventory(ctx context.Context, expectedJail uint32) (NativeInventory, error) {
	var empty NativeInventory
	if ctx == nil {
		return empty, ErrInventory
	}
	if expectedJail != 0 {
		return empty, ErrInventoryPlatform
	}
	jailed, err := unix.SysctlUint32("security.jail.jailed")
	if err != nil {
		return empty, ErrInventory
	}
	if jailed != 0 {
		return empty, ErrInventoryPlatform
	}
	rawVersion, err := query(ctx, "/usr/local/sbin/opnsense-version")
	if err != nil {
		return empty, ErrInventory
	}
	version, valid := systemVersion(rawVersion)
	if !valid || !supportedOPNsenseVersion(version) {
		return empty, unsupportedOPNsensePlatform(rawVersion, "")
	}
	kernel, err := query(ctx, "/bin/freebsd-version", "-k")
	if err != nil || len(strings.Fields(kernel)) != 1 {
		return empty, ErrInventory
	}
	if strings.TrimSpace(kernel) != "14.3-RELEASE-p16" {
		return empty, unsupportedOPNsensePlatform(rawVersion, kernel)
	}
	boot, err := unix.SysctlRaw("kern.boot_id")
	if err != nil || len(boot) != 16 {
		return empty, ErrInventory
	}
	bootID, err := uuid.FromBytes(boot)
	if err != nil || bootID == uuid.Nil {
		return empty, ErrInventory
	}
	rows, digest, gateways, err := readInventoryConfig()
	if err != nil {
		return empty, err
	}
	devices, err := net.Interfaces()
	if err != nil {
		return empty, ErrInventory
	}
	byName := map[string]net.Interface{}
	for _, device := range devices {
		byName[device.Name] = device
	}
	result := NativeInventory{Version: version, KernelVersion: strings.TrimSpace(kernel), BootID: bootID.String(), ConfigurationDigest: digest, Interfaces: make([]InventoryInterface, 0, len(rows))}
	for _, row := range rows {
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		item := InventoryInterface{InventoryDeclaration: row, AddressFamilies: []string{}, Link: "unknown"}
		if device, found := byName[row.Device]; found {
			if device.MTU < 0 {
				return empty, ErrInventory
			}
			item.MTU = uint32(device.MTU)
			addresses, err := device.Addrs()
			if err != nil {
				return empty, ErrInventory
			}
			families := map[string]bool{}
			for _, address := range addresses {
				ip, _, err := net.ParseCIDR(address.String())
				if err != nil {
					return empty, ErrInventory
				}
				if ip.To4() != nil {
					families["ipv4"] = true
				} else if ip.To16() != nil {
					families["ipv6"] = true
				} else {
					return empty, ErrInventory
				}
			}
			for family := range families {
				item.AddressFamilies = append(item.AddressFamilies, family)
			}
			sort.Strings(item.AddressFamilies)
			if device.Flags&net.FlagUp == 0 {
				item.Link = "down"
			} else {
				media, err := query(ctx, "/sbin/ifconfig", row.Device)
				if err != nil {
					return empty, ErrInventory
				}
				item.Link, err = ParseInventoryLink(media)
				if err != nil {
					return empty, err
				}
			}
		}
		result.Interfaces = append(result.Interfaces, item)
	}
	paths := readInventoryEgress(ctx, gateways)
	for _, path := range paths {
		index := -1
		for i, item := range result.Interfaces {
			if item.Device != path.NativeDevice || !slices.Contains(item.AddressFamilies, path.Family) || item.Link == "down" {
				continue
			}
			if index != -1 {
				index = -1
				break
			}
			index = i
		}
		if index != -1 {
			item := &result.Interfaces[index]
			item.EgressPaths = append(item.EgressPaths, path)
		}
	}
	_, after, _, err := readInventoryConfig()
	if err != nil || digest != after {
		return empty, ErrInventory
	}
	return result, nil
}

func readInventoryConfig() ([]InventoryDeclaration, string, []domain.InventoryEgressPath, error) {
	raw, err := readInventoryConfigBytes()
	if err != nil {
		return nil, "", nil, err
	}
	defer clear(raw)
	rows, digest, err := ParseInventoryConfig(raw)
	if err != nil {
		return nil, "", nil, err
	}
	return rows, digest, declaredInventoryGateways(raw, rows), nil
}

func readInventoryConfigBytes() ([]byte, error) {
	fd, err := unix.Open("/conf/config.xml", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrInventory
	}
	file := os.NewFile(uintptr(fd), "OPNsense configuration")
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 16<<20 {
		return nil, ErrInventory
	}
	raw, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil || int64(len(raw)) != info.Size() {
		clear(raw)
		return nil, ErrInventory
	}
	return raw, nil
}
