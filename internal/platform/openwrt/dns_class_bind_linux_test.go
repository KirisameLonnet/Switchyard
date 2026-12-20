//go:build linux

package openwrt

import (
	"errors"
	"testing"

	"switchyard/internal/domain"
)

func TestBindDNSClassWithMarksMultiBinding(t *testing.T) {
	f := newFakeIP()
	old := sinkIP
	sinkIP = f.run
	t.Cleanup(func() { sinkIP = old })

	sink := domain.DNSClassSink{Device: "swysink", Table: 200, Priority: 90}
	gClaude := domain.DNSGroupVersion{TenantID: "t", LibraryID: "lib", GroupID: "claude", Revision: 1}
	gUU := domain.DNSGroupVersion{TenantID: "t", LibraryID: "lib", GroupID: "uu", Revision: 1}
	gOther := domain.DNSGroupVersion{TenantID: "t", LibraryID: "lib", GroupID: "other", Revision: 1}

	marks := []domain.DNSClassMarkRoute{
		{Group: gClaude, Mark: 0x400000, Mask: 0xff0000},
		{Group: gUU, Mark: 0x500000, Mask: 0xff0000},
	}
	bClaude := domain.DNSClassUpstreamBinding{Group: gClaude, Mark: 0x400000, Mask: 0xff0000}
	bUU := domain.DNSClassUpstreamBinding{Group: gUU, Mark: 0x500000, Mask: 0xff0000}
	bOther := domain.DNSClassUpstreamBinding{Group: gOther, Mark: 0x600000, Mask: 0xff0000}

	if err := ApplyDNSClassSink(t.Context(), sink, marks); err != nil {
		t.Fatalf("apply dual-mark sink: %v", err)
	}

	// Both bound classes succeed when the full mark set is passed.
	for _, tc := range []struct {
		name    string
		binding domain.DNSClassUpstreamBinding
	}{
		{"claude", bClaude},
		{"uu", bUU},
	} {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			fn, err := BindDNSClassWithMarks(tc.binding, &sink, marks)
			if err != nil || fn == nil {
				t.Fatalf("expected bind to succeed for %s, got fn=%v err=%v", tc.name, fn, err)
			}
		})
	}

	// Binding not present in marks is rejected.
	if _, err := BindDNSClassWithMarks(bOther, &sink, marks); !errors.Is(err, errDNSClassNoSink) {
		t.Fatalf("expected errDNSClassNoSink for unlisted binding, got %v", err)
	}
	if _, err := BindDNSClassWithMarks(bClaude, &sink, nil); !errors.Is(err, errDNSClassNoSink) {
		t.Fatalf("expected errDNSClassNoSink for empty marks, got %v", err)
	}
	if _, err := BindDNSClassWithMarks(bClaude, nil, marks); !errors.Is(err, errDNSClassNoSink) {
		t.Fatalf("expected errDNSClassNoSink for nil sink, got %v", err)
	}

	// Single-mark BindDNSClass still rejects the sibling rule at sink.Priority.
	if _, err := BindDNSClass(bClaude, &sink); !errors.Is(err, ErrDNSClassSink) {
		t.Fatalf("expected BindDNSClass with sibling rule to return ErrDNSClassSink, got %v", err)
	}

	// Adding a third undeclared foreign rule at sink.Priority is rejected.
	f.rules = append(f.rules, "90 0x700000/0xff0000 300")
	if _, err := BindDNSClassWithMarks(bClaude, &sink, marks); !errors.Is(err, ErrDNSClassSink) {
		t.Fatalf("expected ErrDNSClassSink with foreign rule at sink.Priority, got %v", err)
	}
}
