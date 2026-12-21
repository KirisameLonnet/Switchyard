package opnsense

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var ErrInventory = errors.New("OPNsense native inventory configuration or running state is unavailable")
var ErrInventoryPlatform = errors.New("unsupported-capability: native inventory requires OPNsense 26.1.11_10 / FreeBSD 14.3-RELEASE-p16 in the root jail")

func supportedOPNsenseVersion(version string) bool {
	return version == "26.1.11" || version == "26.1.11_10"
}

func supportedOPNsenseBanner(banner string) bool {
	b := strings.TrimSpace(banner)
	return b == "OPNsense 26.1.11 (amd64)" || b == "OPNsense 26.1.11_10 (amd64)"
}

// unsupportedOPNsensePlatform reports the exact detected release without
// changing which releases are accepted.
func unsupportedOPNsensePlatform(version, kernel string) error {
	detected := strings.TrimSpace(version)
	if detected == "" {
		detected = "unknown version"
	}
	if k := strings.TrimSpace(kernel); k != "" {
		detected += " / " + k
	}
	return fmt.Errorf("%w: detected %s is not in the supported list (OPNsense 26.1.11_10 / FreeBSD 14.3-RELEASE-p16); see docs/zh-CN/compatibility.md#固件升级与回退", ErrInventoryPlatform, detected)
}

type InventoryDeclaration struct {
	ConfigurationID string `json:"nativeConfigId"`
	Device          string `json:"nativeName"`
	Description     string `json:"nativeDescription"`
}

// ParseInventoryConfig projects only interface configuration keys, device
// names and descriptions. Passwords, VPN credentials and certificates are
// never part of the returned model or an error.
func ParseInventoryConfig(raw []byte) ([]InventoryDeclaration, string, error) {
	if len(raw) == 0 || len(raw) > 16<<20 {
		return nil, "", ErrInventory
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	root, err := decoder.Token()
	for err == nil {
		if _, ok := root.(xml.StartElement); ok {
			break
		}
		root, err = decoder.Token()
	}
	start, ok := root.(xml.StartElement)
	if err != nil || !ok || start.Name.Local != "opnsense" || start.Name.Space != "" {
		return nil, "", ErrInventory
	}
	var result []InventoryDeclaration
	found := false
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, "", ErrInventory
		}
		switch item := token.(type) {
		case xml.StartElement:
			if item.Name.Local != "interfaces" || item.Name.Space != "" {
				if decoder.Skip() != nil {
					return nil, "", ErrInventory
				}
				continue
			}
			if found {
				return nil, "", ErrInventory
			}
			found = true
			result, err = parseInventoryInterfaceSection(decoder)
			if err != nil {
				return nil, "", ErrInventory
			}
		case xml.EndElement:
			if item.Name != start.Name || !found {
				return nil, "", ErrInventory
			}
			for {
				token, err := decoder.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					return nil, "", ErrInventory
				}
				if text, ok := token.(xml.CharData); !ok || strings.TrimSpace(string(text)) != "" {
					return nil, "", ErrInventory
				}
			}
			digest := sha256.Sum256(raw)
			return result, hex.EncodeToString(digest[:]), nil
		}
	}
}

func parseInventoryInterfaceSection(decoder *xml.Decoder) ([]InventoryDeclaration, error) {
	rows := []InventoryDeclaration{}
	seen := map[string]bool{}
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, ErrInventory
		}
		switch section := token.(type) {
		case xml.StartElement:
			name := section.Name.Local
			if section.Name.Space != "" || !inventoryNativeName(name) || seen[name] || len(rows) >= 4096 {
				return nil, ErrInventory
			}
			seen[name] = true
			row := InventoryDeclaration{ConfigurationID: "interfaces/" + name}
			fields := map[string]bool{}
			for {
				token, err := decoder.Token()
				if err != nil {
					return nil, ErrInventory
				}
				if end, ok := token.(xml.EndElement); ok {
					if end.Name != section.Name {
						return nil, ErrInventory
					}
					break
				}
				field, ok := token.(xml.StartElement)
				if !ok {
					continue
				}
				if field.Name.Space != "" || field.Name.Local != "if" && field.Name.Local != "descr" {
					if decoder.Skip() != nil {
						return nil, ErrInventory
					}
					continue
				}
				if fields[field.Name.Local] {
					return nil, ErrInventory
				}
				fields[field.Name.Local] = true
				var value string
				if decoder.DecodeElement(&value, &field) != nil {
					return nil, ErrInventory
				}
				if field.Name.Local == "if" {
					row.Device = value
				} else {
					row.Description = value
				}
			}
			if !fields["if"] || !inventoryNativeName(row.Device) || len(row.Description) > 256 {
				return nil, ErrInventory
			}
			rows = append(rows, row)
		case xml.EndElement:
			if section.Name.Local != "interfaces" {
				return nil, ErrInventory
			}
			slices.SortFunc(rows, func(a, b InventoryDeclaration) int { return strings.Compare(a.ConfigurationID, b.ConfigurationID) })
			return rows, nil
		}
	}
}

func inventoryNativeName(value string) bool {
	return value != "" && len(value) <= 64 && !strings.HasPrefix(value, "-") && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
	}) < 0
}

// ParseInventoryLink preserves unknown media states instead of inferring
// physical reachability from the administrative IFF_UP or IFF_RUNNING flag.
func ParseInventoryLink(raw string) (string, error) {
	status := "unknown"
	seen := false
	for _, line := range strings.Split(raw, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "status:")
		if !ok {
			continue
		}
		if seen {
			return "", ErrInventory
		}
		seen = true
		switch strings.TrimSpace(value) {
		case "active", "associated":
			status = "up"
		case "no carrier":
			status = "down"
		default:
			status = "unknown"
		}
	}
	return status, nil
}
