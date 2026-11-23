package inventory

import (
	"context"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxLocalInterfaces = 4096

var (
	ErrLocalInterfacesPermission = errors.New("local interface observation permission denied")
	ErrLocalInterfacesUnknown    = errors.New("local interface observation unavailable or invalid")
)

// LocalInterfaceObservation is an untrusted, partial observation from the
// executing OS thread's current Linux network namespace. IfIndex is ephemeral and
// is not a stable ID. AdminUp and RunningFlag mirror only IFF_UP and
// IFF_RUNNING; neither establishes reachability, carrier, health or ownership.
// OperationalState is unknown because these flags are not an operstate read.
type LocalInterfaceObservation struct {
	Name             string
	IfIndex          int
	MTU              int
	AdminUp          bool
	RunningFlag      bool
	OperationalState string
}

// ObserveLocalInterfaces makes one standard-library RTM_GETLINK query in the
// executing OS thread's namespace. The standard library sends a read-only netlink
// request and may receive hardware addresses in the native response. This
// function neither returns nor logs hardware/IP addresses or native payloads.
// It makes no configuration change and does not query IP addresses.
//
// A successful empty slice means only that this particular call returned no
// entries: it is not authoritative absence or proof of completeness. No
// stable identity, tenant, authorization, freshness or trust is established.
// net.Interfaces cannot be interrupted by context; cancellation is checked
// before and after the synchronous call and may wait for it to return. The
// interface count limit is checked only after net.Interfaces has received the
// response; it does not bound the standard library's kernel receive memory.
func ObserveLocalInterfaces(ctx context.Context) ([]LocalInterfaceObservation, error) {
	return observeLocalInterfaces(ctx, net.Interfaces)
}

func observeLocalInterfaces(ctx context.Context, interfaces func() ([]net.Interface, error)) ([]LocalInterfaceObservation, error) {
	if ctx == nil || interfaces == nil {
		return nil, ErrLocalInterfacesUnknown
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	items, err := interfaces()
	if canceled := ctx.Err(); canceled != nil {
		return nil, canceled
	}
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, ErrLocalInterfacesPermission
		}
		return nil, ErrLocalInterfacesUnknown
	}
	if len(items) > maxLocalInterfaces {
		return nil, ErrLocalInterfacesUnknown
	}
	result := make([]LocalInterfaceObservation, 0, len(items))
	names := make(map[string]bool, len(items))
	indexes := make(map[int]bool, len(items))
	for _, item := range items {
		name := item.Name
		if len(name) == 0 || len(name) > 15 || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) || item.Index <= 0 || item.MTU <= 0 || names[name] || indexes[item.Index] {
			return nil, ErrLocalInterfacesUnknown
		}
		names[name], indexes[item.Index] = true, true
		result = append(result, LocalInterfaceObservation{Name: name, IfIndex: item.Index, MTU: item.MTU, AdminUp: item.Flags&net.FlagUp != 0, RunningFlag: item.Flags&net.FlagRunning != 0, OperationalState: "unknown"})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].IfIndex < result[j].IfIndex })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
