// benchgen writes the inputs of the forwarding benchmark: RULES.nft and
// ROUTES.batch. The nft text is rendered by the production OpenWrt policy
// compiler (compiler.RenderOpenWrtPolicy) from synthetic prefix lists whose
// length distribution and counts come from a statistics-only profile.
//
//	benchgen -profile profile-wrtdorm.json -scale a|b -out DIR
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type profileFile struct {
	MainTablePrefixRoutes int            `json:"mainTablePrefixRoutes"`
	ChnroutesRoutes       int            `json:"chnroutesRoutes"`
	SmallLists            map[string]int `json:"smallLists"`
	Histogram             map[string]int `json:"prefixLengthHistogram"`
	ConntrackCount        int            `json:"conntrackCount"`
	MosdnsRuleFiles       []struct {
		Name, Group string
		Bytes       int
	} `json:"mosdnsRuleFiles"`
	BytesPerEntry int `json:"domainBytesPerEntryAssumed"`
}

const (
	table       = "swybench"
	ingress     = "swyc0"
	egressIface = "swys0"
	gateway     = "10.99.2.2"
	addrSource  = "10.99.1.2/32"
	dnsSource   = "10.99.1.3/32"
)

type slot struct {
	mark, table, lookup, terminal uint32
}

var order = []string{"chn", "steam", "apple", "default"}
var slots = map[string]slot{
	"chn": {0x10000, 10001, 80, 81}, "steam": {0x20000, 10002, 82, 83},
	"apple": {0x30000, 10003, 84, 85}, "default": {0x40000, 10004, 86, 87},
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "benchgen:", err)
	os.Exit(1)
}

// pool returns n distinct, non-adjacent prefixes in public space following the
// histogram's shape, largest blocks first.
func pool(hist map[string]int, n int) []netip.Prefix {
	total := 0
	for _, c := range hist {
		total += c
	}
	counts := map[int]int{}
	sum := 0
	var lens []int
	for k, c := range hist {
		l, _ := strconv.Atoi(k)
		counts[l] = c * n / total
		sum += counts[l]
		lens = append(lens, l)
	}
	sort.Ints(lens)
	for i := 0; sum < n; i++ { // distribute the rounding remainder over the widest buckets
		l := lens[len(lens)-1-i%len(lens)]
		counts[l]++
		sum++
	}
	var octets []int
	for o := 11; o <= 223; o++ {
		if o == 100 || o == 127 || o == 169 || o == 172 || o == 192 || o == 198 {
			continue
		}
		octets = append(octets, o)
	}
	cursor := uint64(octets[0]) << 24
	var out []netip.Prefix
	for i := 0; i < len(lens); i++ { // widest blocks first
		l := lens[i]
		size := uint64(1) << (32 - l)
		for c := 0; c < counts[l]; c++ {
			start := (cursor + size - 1) / size * size
			for !slices.Contains(octets, int(start>>24)) {
				start = (start>>24 + 1) << 24
				start = (start + size - 1) / size * size
			}
			var a [4]byte
			a[0], a[1], a[2], a[3] = byte(start>>24), byte(start>>16), byte(start>>8), byte(start)
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(a), l))
			cursor = start + size + 256
		}
	}
	return out
}

type list struct {
	name     string
	exit     string
	prefixes []netip.Prefix
}

func model(lease, iface string, src string, dns *domain.OpenWrtDNSPolicy) compiler.OpenWrtPolicyModel {
	scope := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}
	m := compiler.OpenWrtPolicyModel{NodeID: "node", NamespaceID: "root", OwnerTenant: "tenant",
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: "1.1.1",
		Lease: domain.OpenWrtForwardLease{LeaseID: lease, NetworkInterface: "lan"}, Scope: &scope,
		ForwardingBaseDigest: strings.Repeat("a", 64), ClassifierBaseDigest: strings.Repeat("b", 64),
		Sources: []domain.LinuxForwardBlock{{SubjectID: "client-" + lease, Interface: iface, Source: netip.MustParsePrefix(src)}}, DNS: dns}
	for _, key := range order {
		s := slots[key]
		m.Egresses = append(m.Egresses, compiler.OpenWrtPolicyEgress{ID: key, LeaseID: key, Interface: egressIface,
			Gateway: netip.MustParseAddr(gateway), Mark: s.mark, Mask: 0xff0000, Table: s.table,
			LookupPriority: s.lookup, TerminalPriority: s.terminal, MaxPacketBytes: 1380})
	}
	return m
}

func main() {
	profilePath := flag.String("profile", "", "statistics profile")
	scale := flag.String("scale", "a", "a: wrtdorm-order sizes; b: upper bound, one source of 16384")
	outDir := flag.String("out", "", "output directory")
	flag.Parse()
	raw, err := os.ReadFile(*profilePath)
	if err != nil {
		die(err)
	}
	var p profileFile
	if err := json.Unmarshal(raw, &p); err != nil {
		die(err)
	}
	chn := p.ChnroutesRoutes
	if *scale == "b" {
		chn = 16384
	} else if *scale != "a" {
		die(fmt.Errorf("unknown scale %q", *scale))
	}
	small := []string{"steam", "apple", "ak", "stun"}
	listTotal := chn
	for _, s := range small {
		listTotal += p.SmallLists[s]
	}
	poolSize := listTotal
	if *scale == "a" && p.MainTablePrefixRoutes > poolSize {
		poolSize = p.MainTablePrefixRoutes // the main table also holds routes that no set mentions
	}
	all := pool(p.Histogram, poolSize)
	rand.New(rand.NewPCG(1429, 1)).Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	exits := map[string]string{"steam": "steam", "apple": "apple", "ak": "steam", "stun": "apple"}
	var lists []list
	at := 0
	for _, s := range small {
		lists = append(lists, list{s, exits[s], all[at : at+p.SmallLists[s]]})
		at += p.SmallLists[s]
	}
	lists = append(lists, list{"chnroutes", "chn", all[at : at+chn]})
	at += chn
	routeOnly := all[at:]

	// Address program: first-match lists, default route last.
	def := domain.Action{Kind: domain.ActionRoute, Egress: "default"}
	policy := domain.Policy{Default: &def}
	for i, l := range lists {
		policy.Rules = append(policy.Rules, domain.Rule{ID: l.name, Order: int64(i + 1),
			Match: domain.Match{Destinations: l.prefixes}, Action: domain.Action{Kind: domain.ActionRoute, Egress: l.exit}})
	}
	addrProgram, err := compiler.CompileOpenWrtPolicyProgram("tenant", policy, model("roles", ingress, addrSource, nil))
	if err != nil {
		die(fmt.Errorf("address program: %w", err))
	}
	addrText, err := compiler.RenderOpenWrtPolicy(addrProgram)
	if err != nil {
		die(err)
	}

	// Domain program: three resolver groups ordered, default block. The member
	// domains stay in the resolver; the kernel holds only the resolved addresses.
	node := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	resolver := domain.DNSResolverScope{Node: node, IngressPointID: "lan", ResolverID: "mosdns", Generation: 1}
	type grp struct {
		id, exit string
		entries  int
	}
	groups := []grp{{"domestic", "chn", 0}, {"overseas", "default", 0}, {"special", "steam", 0}}
	bpe := p.BytesPerEntry
	for _, f := range p.MosdnsRuleFiles {
		for i := range groups {
			if groups[i].id == f.Group {
				groups[i].entries += f.Bytes / bpe
			}
		}
	}
	var dnsGroups []domain.DNSDomainGroup
	dnsPolicy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}
	dns := &domain.OpenWrtDNSPolicy{Scope: resolver, IngressDevice: ingress, ResponseSequence: "response", TimeoutSeconds: 3600,
		ClientNetworks: []netip.Prefix{netip.MustParsePrefix(dnsSource)}}
	for i, g := range groups {
		m, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{
			Version: domain.DNSGroupVersion{TenantID: "tenant", LibraryID: "lib", GroupID: g.id, Revision: 1},
			Include: []domain.DNSDomainPattern{{Kind: domain.DNSSuffix, Name: g.id + ".test"}}})
		if err != nil {
			die(err)
		}
		grp := m.Group()
		dnsGroups = append(dnsGroups, grp)
		dnsPolicy.Rules = append(dnsPolicy.Rules, domain.Rule{ID: g.id, Order: int64(i + 1),
			Match:  domain.Match{Destinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
			Action: domain.Action{Kind: domain.ActionRoute, Egress: g.exit}})
		dns.Routes = append(dns.Routes, domain.LinuxDNSBinding{SubjectID: "client-dns", RuleID: g.id, Group: grp.Version})
		dns.RuleOrder = append(dns.RuleOrder, g.id)
	}
	dns.Group, dns.AdditionalGroups = dnsGroups[0], dnsGroups[1:]
	dnsProgram, err := compiler.CompileOpenWrtPolicyProgram("tenant", dnsPolicy, model("dns", ingress, dnsSource, dns))
	if err != nil {
		die(fmt.Errorf("domain program: %w", err))
	}
	dnsText, err := compiler.RenderOpenWrtPolicy(dnsProgram)
	if err != nil {
		die(err)
	}

	// Element counts of the resolved-address sets. A: the addresses live at one
	// time are bounded by conntrack, split by the groups' rule-entry shares.
	// B: every set at its declared capacity.
	totalEntries := 0
	for _, g := range groups {
		totalEntries += g.entries
	}
	fills := map[string]int{}
	dnsSets := map[string]string{}
	for i, g := range groups {
		name, _ := compiler.OpenWrtDNSSetIdentity(domain.DNSAddressSetKey{Resolver: resolver, Group: dnsGroups[i].Version, Family: domain.PathIPv4})
		dnsSets[g.id] = name
		if *scale == "b" {
			fills[g.id] = compiler.OpenWrtDNSSetCapacity
		} else {
			fills[g.id] = max(p.ConntrackCount*g.entries/totalEntries, 1)
		}
	}

	var nft bytes.Buffer
	fmt.Fprintf(&nft, "# Generated by benchgen scale=%s from synthetic prefixes; nft text rendered by compiler.RenderOpenWrtPolicy.\n", *scale)
	fmt.Fprintf(&nft, "table inet %s {\n", table)
	nft.Write(addrText)
	nft.Write(dnsText)
	nft.WriteString("\tchain swy_hook_pre { type filter hook prerouting priority -150; policy accept; jump swy_roles_cls; jump swy_dns_cls; }\n")
	nft.WriteString("\tchain swy_hook_fwd { type filter hook forward priority -10; policy accept; jump swy_roles; jump swy_dns; }\n}\n")
	next := uint32(100<<24 | 64<<16) // 100.64.0.0, synthetic resolved addresses
	for _, g := range groups {
		var members []string
		for n := 0; n < fills[g.id]; n++ {
			next++
			a := netip.AddrFrom4([4]byte{byte(next >> 24), byte(next >> 16), byte(next >> 8), byte(next)})
			members = append(members, a.String()+" timeout 3600s")
		}
		if g.id == "domestic" { // the bench server answers on this group's set
			members[0] = gateway + " timeout 3600s"
			members[1] = "10.99.2.3 timeout 3600s" // second server address, used by the dd+nc fallback
		}
		for i := 0; i < len(members); i += 1024 {
			fmt.Fprintf(&nft, "add element inet %s %s { %s }\n", table, dnsSets[g.id], strings.Join(members[i:min(i+1024, len(members))], ", "))
		}
	}

	var routes bytes.Buffer
	routes.WriteString("# ip -batch file for the swy-rt namespace; synthetic prefixes, next hop is the bench server.\n")
	for _, key := range order {
		s := slots[key]
		fmt.Fprintf(&routes, "rule add priority %d fwmark 0x%x/0xff0000 lookup %d\n", s.lookup, s.mark, s.table)
		fmt.Fprintf(&routes, "rule add priority %d fwmark 0x%x/0xff0000 unreachable\n", s.terminal, s.mark)
		fmt.Fprintf(&routes, "route add default via %s dev %s table %d\n", gateway, egressIface, s.table)
	}
	nRoutes := 0
	emit := func(ps []netip.Prefix) {
		for _, pf := range ps {
			fmt.Fprintf(&routes, "route add %s via %s dev %s\n", pf, gateway, egressIface)
			nRoutes++
		}
	}
	for _, l := range lists {
		emit(l.prefixes)
	}
	emit(routeOnly)

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		die(err)
	}
	write := func(name string, b []byte) string {
		if err := os.WriteFile(filepath.Join(*outDir, name), b, 0o644); err != nil {
			die(err)
		}
		s := sha256.Sum256(b)
		return fmt.Sprintf("%x", s)
	}
	setElems := 0
	for _, s := range addrProgram.Routing.AddressSets {
		setElems += len(s.Prefixes)
	}
	dnsElems := 0
	for _, n := range fills {
		dnsElems += n
	}
	domainEntries := map[string]int{}
	for _, g := range groups {
		domainEntries[g.id] = g.entries
	}
	manifest := map[string]any{
		"scale": *scale, "nftVersionAssumed": "1.1.1",
		"addressListPrefixes": listTotal, "addressSetsInProgram": len(addrProgram.Routing.AddressSets),
		"addressSetElements": setElems, "addressRoutesInProgram": len(addrProgram.Routing.Routes),
		"domainGroups": len(groups), "domainProgramRoutes": len(dnsProgram.Routing.Routes),
		"dnsSetElements": dnsElems, "dnsSetElementsPerGroup": fills, "dnsSetCapacity": compiler.OpenWrtDNSSetCapacity,
		"estimatedMosdnsDomainEntries": domainEntries, "kernelRoutesInBatch": nRoutes,
		"rulesNftBytes": nft.Len(), "rulesNftLines": bytes.Count(nft.Bytes(), []byte("\n")),
	}
	manifest["rulesNftSha256"] = write("RULES.nft", nft.Bytes())
	manifest["routesBatchSha256"] = write("ROUTES.batch", routes.Bytes())
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	write("INPUTS.json", append(mb, '\n'))
	fmt.Println(string(mb))
}
