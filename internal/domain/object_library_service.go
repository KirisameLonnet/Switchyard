package domain

import (
	"cmp"
	"slices"
)

const MaxObjectLibraryServiceGroups = 64
const MaxLibraryServicePorts = 64

type LibraryServiceGroup struct {
	ID               string               `json:"id"`
	Name             string               `json:"name"`
	Protocols        []uint16             `json:"protocols"`
	DestinationPorts []LibraryServicePort `json:"destinationPorts,omitempty"`
}

type LibraryServicePort struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

// Canonical assigns the same definition to equivalent ordered or overlapping
// port selections. ICMP and ICMPv6 can only match a protocol, not a port.
func (g LibraryServiceGroup) Canonical() (LibraryServiceGroup, error) {
	if !inventoryID(g.ID) || !inventoryID(g.Name) || len(g.Protocols) == 0 ||
		len(g.Protocols) > 4 || len(g.DestinationPorts) > MaxLibraryServicePorts {
		return LibraryServiceGroup{}, ErrObjectLibrary
	}
	g.Protocols = slices.Clone(g.Protocols)
	slices.Sort(g.Protocols)
	for index, protocol := range g.Protocols {
		if index > 0 && g.Protocols[index-1] == protocol {
			return LibraryServiceGroup{}, ErrObjectLibrary
		}
		switch protocol {
		case 6, 17:
		case 1, 58:
			if len(g.DestinationPorts) != 0 {
				return LibraryServiceGroup{}, ErrObjectLibrary
			}
		default:
			return LibraryServiceGroup{}, ErrObjectLibrary
		}
	}
	ports := slices.Clone(g.DestinationPorts)
	slices.SortFunc(ports, func(a, b LibraryServicePort) int {
		return cmp.Or(cmp.Compare(a.First, b.First), cmp.Compare(a.Last, b.Last))
	})
	g.DestinationPorts = nil
	for _, port := range ports {
		if port.First == 0 || port.Last < port.First {
			return LibraryServiceGroup{}, ErrObjectLibrary
		}
		if last := len(g.DestinationPorts) - 1; last >= 0 && int(port.First) <= int(g.DestinationPorts[last].Last)+1 {
			g.DestinationPorts[last].Last = max(g.DestinationPorts[last].Last, port.Last)
		} else {
			g.DestinationPorts = append(g.DestinationPorts, port)
		}
	}
	return g, nil
}

// PolicyServiceGroup keeps the exact authorized published version with the
// canonical match definition used by the offline compiler.
type PolicyServiceGroup struct {
	TenantID   string              `json:"tenantId"`
	LibraryID  string              `json:"libraryId"`
	Revision   uint64              `json:"revision,string"`
	Digest     string              `json:"sha256"`
	Definition LibraryServiceGroup `json:"definition"`
}

func (p PolicyServiceGroup) Reference() ObjectLibraryReference {
	return ObjectLibraryReference{TenantID: p.TenantID, LibraryID: p.LibraryID, Revision: p.Revision, Digest: p.Digest}
}
