//go:build linux

package openwrt

import (
	"context"
	"errors"
	"slices"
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
	mark := domain.DNSClassMarkRoute{Group: binding.Group, Mark: binding.Mark, Mask: binding.Mask}
	return BindDNSClassWithMarks(binding, sink, []domain.DNSClassMarkRoute{mark})
}

// BindDNSClassWithMarks builds the marked exchange for one class after reading
// back the sink against the policy's full set of bound class marks. Every
// legitimate sibling class rule at sink.Priority stays allowed while any
// undeclared foreign rule is still refused.
func BindDNSClassWithMarks(binding domain.DNSClassUpstreamBinding, sink *domain.DNSClassSink, marks []domain.DNSClassMarkRoute) (dnsgate.ExchangeFunc, error) {
	if sink == nil || len(marks) == 0 {
		return nil, errDNSClassNoSink
	}
	if !slices.ContainsFunc(marks, func(m domain.DNSClassMarkRoute) bool {
		return m.Group == binding.Group && m.Mark == binding.Mark && m.Mask == binding.Mask
	}) {
		return nil, errDNSClassNoSink
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ObserveDNSClassSink(ctx, *sink, marks); err != nil {
		return nil, errors.Join(errDNSClassNoSink, err)
	}
	return dnsgate.BoundExchange(binding.Mark)
}
