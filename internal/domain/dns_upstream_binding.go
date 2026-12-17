package domain

// DNSClassUpstreamBinding binds the DNS gate's upstream queries for one
// whitelisted domain class to that class's own traffic egress. The gate marks
// the upstream socket with Mark; the node's OUTPUT classifier rewrites that mark
// through the class's selector group (or its single fixed egress), so a query
// leaves by exactly the egress the class traffic uses, and one selector switch
// moves both. The class's egress is never named here: it is derived from the
// class's routes, so the two cannot disagree.
//
// Mark and Mask are Switchyard's own allocation. Mask must equal the mask the
// class's egress marks occupy so the rewrite replaces every bit of Mark.
type DNSClassUpstreamBinding struct {
	Group DNSGroupVersion `json:"group"`
	Mark  uint32          `json:"mark"`
	Mask  uint32          `json:"mask"`
}

// DNSClassMarkRoute is one resolved binding. SelectorID names the class's
// selector group; with no selector the class has one fixed egress whose mark is
// EgressMark. A class whose selector is not published (every candidate
// unavailable) has Blocked set and renders as a drop.
type DNSClassMarkRoute struct {
	Group      DNSGroupVersion `json:"group"`
	Mark       uint32          `json:"mark"`
	Mask       uint32          `json:"mask"`
	SelectorID string          `json:"selectorId,omitempty"`
	EgressMark uint32          `json:"egressMark,omitempty"`
	Blocked    bool            `json:"blocked,omitempty"`
}

// DNSClassSink is the fail-closed fallback for class-marked upstream sockets.
// RPDB must hold, at Priority, `fwmark Mark/Mask lookup Table` for every bound
// mark, and Table must hold only `default dev Device`. The class OUTPUT chain
// rewrites the mark before the packet leaves; if that chain is missing, the
// packet stays on Device, a dummy interface that discards everything, and never
// reaches a real egress or the host default route. (unreachable, prohibit and
// blackhole routes cannot be used: they fail the socket's own route lookup.)
type DNSClassSink struct {
	Device   string `json:"device"`
	Table    uint32 `json:"table"`
	Priority uint32 `json:"priority"`
}
