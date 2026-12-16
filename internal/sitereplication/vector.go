// Package sitereplication replicates product intent between the two peer
// sites of the control plane. Every site keeps a complete etcd authority; this
// package only moves changes between the two, using version vectors so that a
// concurrent edit is reported instead of silently overwritten.
package sitereplication

import "sort"

// VersionVector counts local writes per site. A local write increments only the
// writing site's component; a replicated write copies the sender's vector
// unchanged, which is what keeps a replicated write from echoing back.
type VersionVector map[string]uint64

// Ordering is the causal relation of two vectors.
type Ordering uint8

const (
	// Equal means both vectors describe the same version.
	Equal Ordering = iota
	// Dominates means the first vector has seen everything in the second and more.
	Dominates
	// Dominated means the second vector has seen everything in the first and more.
	Dominated
	// Concurrent means each vector holds a write the other has not seen.
	Concurrent
)

func (o Ordering) String() string {
	return [...]string{"equal", "dominates", "dominated", "concurrent"}[o]
}

// Compare relates a to b. A missing component counts as zero.
func Compare(a, b VersionVector) Ordering {
	aAhead, bAhead := false, false
	for site, n := range a {
		if n > b[site] {
			aAhead = true
		}
	}
	for site, n := range b {
		if n > a[site] {
			bAhead = true
		}
	}
	switch {
	case aAhead && bAhead:
		return Concurrent
	case aAhead:
		return Dominates
	case bAhead:
		return Dominated
	}
	return Equal
}

// Clone returns an independent copy.
func (v VersionVector) Clone() VersionVector {
	out := make(VersionVector, len(v))
	for site, n := range v {
		out[site] = n
	}
	return out
}

// Merge returns the component-wise maximum.
func Merge(a, b VersionVector) VersionVector {
	out := a.Clone()
	for site, n := range b {
		if n > out[site] {
			out[site] = n
		}
	}
	return out
}

// Next returns a copy with the site's component advanced by one local write.
// floor is the smallest value a component may take; a key that has no history
// starts there so that a re-created key cannot be dominated by a stale
// tombstone that a peer still remembers.
func (v VersionVector) Next(site string, floor uint64) VersionVector {
	out := v.Clone()
	n := out[site] + 1
	if n < floor {
		n = floor
	}
	out[site] = n
	return out
}

// Sites lists the vector's sites in a stable order.
func (v VersionVector) Sites() []string {
	sites := make([]string, 0, len(v))
	for site := range v {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	return sites
}
