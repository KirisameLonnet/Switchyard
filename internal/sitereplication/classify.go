package sitereplication

import "strings"

// Class says how a key takes part in site replication.
type Class uint8

const (
	// Local keys are site-local run state and are never replicated.
	Local Class = iota
	// Intent keys are product intent objects: replicated with version vectors
	// and reported as a conflict when both sites changed them concurrently.
	Intent
	// Append keys are append-only records. Each is written by one site (the
	// key carries the site and a per-site sequence, or an identifier that is
	// collision free by construction), so replication cannot conflict unless a
	// site breaks that rule, which is then reported like any other conflict.
	Append
)

func (c Class) String() string { return [...]string{"local", "intent", "append"}[c] }

// Replicated reports whether the class crosses between sites.
func (c Class) Replicated() bool { return c == Intent || c == Append }

// Rule classifies the keys matching Pattern. The pattern is a slash separated
// list of segments relative to the etcd root. A segment is a literal, "*" (any
// one segment), "p*" (prefix), "*s" (suffix) or, last only, "**" (the rest).
// Tenant, node, namespace and resource identifiers are encoded segments, so a
// pattern never looks at their text; product logic must not branch on them.
type Rule struct {
	Pattern string
	Class   Class
	Reason  string
	// Undecided marks a family that could not be placed with confidence. It is
	// treated as Local and reported, never silently replicated.
	Undecided bool
}

// Classification is the outcome of Classify.
type Classification struct {
	Class     Class
	Rule      *Rule
	Undecided bool
	// Unmatched is set when no rule matched. The key is handled as Local and
	// reported once per shape instead of being replicated by accident.
	Unmatched bool
}

// Classify finds the first rule that matches the root-relative key.
func Classify(rules []Rule, relative string) Classification {
	segments := strings.Split(strings.Trim(relative, "/"), "/")
	for i := range rules {
		if matchPattern(rules[i].Pattern, segments) {
			return Classification{Class: rules[i].Class, Rule: &rules[i], Undecided: rules[i].Undecided}
		}
	}
	return Classification{Class: Local, Unmatched: true}
}

func matchPattern(pattern string, segments []string) bool {
	parts := strings.Split(pattern, "/")
	for i, part := range parts {
		if part == "**" && i == len(parts)-1 {
			return len(segments) >= i
		}
		if i >= len(segments) || !matchSegment(part, segments[i]) {
			return false
		}
	}
	return len(parts) == len(segments)
}

func matchSegment(pattern, segment string) bool {
	switch {
	case pattern == "*":
		return true
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(segment, strings.TrimSuffix(pattern, "*"))
	case strings.HasPrefix(pattern, "*"):
		return strings.HasSuffix(segment, strings.TrimPrefix(pattern, "*"))
	}
	return pattern == segment
}

// Shape reduces a key to a stable label for reporting: identifier segments are
// replaced by "*" so one report covers a whole family. Literal segments are the
// ones that appear in some rule.
func Shape(rules []Rule, relative string) string {
	known := map[string]bool{}
	for _, rule := range rules {
		for _, part := range strings.Split(rule.Pattern, "/") {
			known[strings.Trim(part, "*")] = true
		}
	}
	segments := strings.Split(strings.Trim(relative, "/"), "/")
	for i, segment := range segments {
		if !known[segment] || segment == "" {
			segments[i] = "*"
		}
	}
	return strings.Join(segments, "/")
}
