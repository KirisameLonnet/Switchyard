//go:build !linux

package dnsgate

// BoundExchange is unavailable off Linux; callers must surface the error.
func BoundExchange(mark uint32) (ExchangeFunc, error) { return nil, ErrBindingUnsupported }
