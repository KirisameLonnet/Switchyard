//go:build linux

package egressshadow

import (
	"fmt"

	"github.com/jsimonetti/rtnetlink"
)

// linkIndex resolves a device name in the calling thread's namespace. rtnetlink
// opens its socket on demand, so the lookup follows the thread after setns,
// unlike net.InterfaceByName which caches the starting namespace.
func linkIndex(name string) (uint32, error) {
	links, err := threadLinks()
	if err != nil {
		return 0, err
	}
	for _, link := range links {
		if link.Attributes != nil && link.Attributes.Name == name {
			return link.Index, nil
		}
	}
	return 0, fmt.Errorf("%w: %s is not a device in this namespace", ErrNativeProbe, name)
}

// linkName resolves an interface index in the calling thread's namespace.
func linkName(index int) (string, error) {
	if index <= 0 {
		return "", ErrNativeProbe
	}
	links, err := threadLinks()
	if err != nil {
		return "", err
	}
	for _, link := range links {
		if link.Index == uint32(index) && link.Attributes != nil && link.Attributes.Name != "" {
			return link.Attributes.Name, nil
		}
	}
	return "", fmt.Errorf("%w: no device has index %d", ErrNativeProbe, index)
}

func threadLinks() ([]rtnetlink.LinkMessage, error) {
	conn, err := rtnetlink.Dial(nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	defer conn.Close()
	links, err := conn.Link.List()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNativeProbe, err)
	}
	return links, nil
}
