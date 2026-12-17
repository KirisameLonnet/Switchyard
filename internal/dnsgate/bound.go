package dnsgate

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
)

// ErrBindingUnsupported reports that this platform cannot mark upstream
// sockets. A binding is never ignored: the gate answers SERVFAIL instead.
var ErrBindingUnsupported = errors.New("DNS upstream binding requires SO_MARK, which this platform does not provide")

// ExchangeFunc sends one query to the selected upstream.
type ExchangeFunc func(ctx context.Context, upstream netip.AddrPort, request []byte) ([]byte, error)

// FailureCounter counts upstream exchange failures. The zero value is ready.
type FailureCounter struct{ n atomic.Uint64 }

func (c *FailureCounter) Add()          { c.n.Add(1) }
func (c *FailureCounter) Count() uint64 { return c.n.Load() }
