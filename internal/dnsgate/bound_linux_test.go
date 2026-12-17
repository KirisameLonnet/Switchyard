//go:build linux

package dnsgate

import "testing"

func TestBoundExchangeRejectsZeroMark(t *testing.T) {
	if _, err := BoundExchange(0); err == nil {
		t.Fatal("a zero mark would bind nothing")
	}
	if _, err := BoundExchange(0x5100); err != nil {
		t.Fatal(err)
	}
}
