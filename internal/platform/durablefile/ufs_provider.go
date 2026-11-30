package durablefile

import (
	"encoding/xml"
	"errors"
	"regexp"
	"strings"
)

var errUFSStorage = errors.New("UFS durable storage provider is unknown or unsupported")
var virtIODiskName = regexp.MustCompile(`^vtbd(0|[1-9][0-9]*)$`)

type geomReference struct {
	ID string `xml:"ref,attr"`
}
type geomProvider struct {
	ID   string `xml:"id,attr"`
	Name string `xml:"name"`
}
type geomConsumer struct {
	Provider geomReference `xml:"provider"`
}
type storageGeom struct {
	ID        string         `xml:"id,attr"`
	Name      string         `xml:"name"`
	Providers []geomProvider `xml:"provider"`
	Consumers []geomConsumer `xml:"consumer"`
}

type geomMesh struct {
	XMLName xml.Name `xml:"mesh"`
	Classes []struct {
		Name  string        `xml:"name"`
		Geoms []storageGeom `xml:"geom"`
	} `xml:"class"`
}

// Follow kernel GEOM provider references, never a display label or guessed
// partition-name prefix. Multiple backing devices and unknown drivers require
// separate storage capability support.
func ufsVirtIODisk(mounted, topology string) (string, error) {
	if !strings.HasPrefix(mounted, "/dev/") || len(topology) == 0 || len(topology) > 4<<20 {
		return "", errUFSStorage
	}
	var mesh geomMesh
	if xml.Unmarshal([]byte(topology), &mesh) != nil {
		return "", errUFSStorage
	}
	type owner struct {
		class string
		geom  storageGeom
	}
	providers := make(map[string]owner)
	names := make(map[string]string)
	for _, class := range mesh.Classes {
		for _, geom := range class.Geoms {
			for _, provider := range geom.Providers {
				if provider.ID == "" || provider.Name == "" {
					return "", errUFSStorage
				}
				if _, exists := providers[provider.ID]; exists {
					return "", errUFSStorage
				}
				if _, exists := names[provider.Name]; exists {
					return "", errUFSStorage
				}
				providers[provider.ID] = owner{class.Name, geom}
				names[provider.Name] = provider.ID
			}
		}
	}
	current, found := names[strings.TrimPrefix(mounted, "/dev/")]
	if !found {
		return "", errUFSStorage
	}
	seen := make(map[string]bool)
	for len(seen) < len(providers) {
		if seen[current] {
			return "", errUFSStorage
		}
		seen[current] = true
		node, found := providers[current]
		if !found {
			return "", errUFSStorage
		}
		if node.class == "DISK" {
			disk := virtIODiskName.FindStringSubmatch(node.geom.Name)
			if len(node.geom.Consumers) != 0 || disk == nil {
				return "", errUFSStorage
			}
			return disk[1], nil
		}
		// Unknown single-consumer caches cannot be treated as transparent.
		if node.class != "LABEL" && node.class != "PART" || len(node.geom.Consumers) != 1 {
			return "", errUFSStorage
		}
		current = node.geom.Consumers[0].Provider.ID
	}
	return "", errUFSStorage
}
