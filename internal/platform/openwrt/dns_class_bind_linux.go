//go:build linux

package openwrt

import (
	"context"
	"errors"
	"time"

	"switchyard/internal/dnsgate"
	"switchyard/internal/domain"
)

var errDNSClassNoSink = errors.New("DNS class sink is not installed: class upstream sockets are not fenced")

// BindDNSClass builds the marked exchange for one class, but only after the
// product-owned sink is read back. Without it, a missing class chain would leave
// the marked socket on the host default route, so the query is refused before
// any socket is opened.
func BindDNSClass(binding domain.DNSClassUpstreamBinding, sink *domain.DNSClassSink) (dnsgate.ExchangeFunc, error) {
	if sink == nil {
		return nil, errDNSClassNoSink
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mark := domain.DNSClassMarkRoute{Group: binding.Group, Mark: binding.Mark, Mask: binding.Mask}
	if err := ObserveDNSClassSink(ctx, *sink, []domain.DNSClassMarkRoute{mark}); err != nil {
		return nil, errors.Join(errDNSClassNoSink, err)
	}
	return dnsgate.BoundExchange(binding.Mark)
}
