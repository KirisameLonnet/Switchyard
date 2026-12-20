package takeoverbundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"switchyard/internal/domain"
)

// IntentSchemaVersion is the restricted internal JSON format validated by
// compiler.AnalyzeIntentSnapshot.
const IntentSchemaVersion = "switchyard.intent.v1"

// TopologyMode selects how exported bundles are interpreted into a migration
// intent and per-device shadow configurations.
type TopologyMode string

const (
	TopologyAuto     TopologyMode = "auto"
	TopologyTwoNode  TopologyMode = "two-node"
	TopologyFourNode TopologyMode = "four-node"
)

// Default two-node deployment constants from the 2026-12-20 baseline (icsm-1608):
// wrtdorm is the single-site policy router and OPNsense is a downstream
// transparent L3 node whose un-NATed subnet must be returned via its WAN IP.
const (
	DefaultDownstreamSubnet  = "192.168.10.0/24"
	DefaultDownstreamNextHop = "192.168.1.10"
)

const (
	maxGroupMembersPerTable = 256
	defaultExternalProbe    = "203.0.113.1"
	fallbackProbeSource     = "192.0.2.10"
)

// ErrMigrate reports invalid migration inputs.
var ErrMigrate = errors.New("invalid migration input")

// IntentDocument mirrors compiler's switchyard.intent.v1 schema without
// importing internal/compiler. Optional fields use omitempty so null never
// appears in the serialized document.
type IntentDocument struct {
	SchemaVersion string        `json:"schemaVersion"`
	TenantID      string        `json:"tenantId"`
	Default       IntentAction  `json:"defaultAction"`
	Rules         []IntentRule  `json:"rules"`
	Groups        []IntentGroup `json:"addressGroups"`
}

// IntentAction is a rule or default action inside IntentDocument.
type IntentAction struct {
	Kind         string   `json:"kind"`
	Egress       string   `json:"egress,omitempty"`
	Alternatives []string `json:"alternatives,omitempty"`
}

// IntentRule is an ordered routing rule inside IntentDocument.
type IntentRule struct {
	ID     string       `json:"id"`
	Order  int64        `json:"order"`
	Match  IntentMatch  `json:"match"`
	Action IntentAction `json:"action"`
}

// IntentMatch holds rule predicates inside IntentDocument.
type IntentMatch struct {
	Sources            []string         `json:"sources,omitempty"`
	SourceGroups       []IntentGroupRef `json:"sourceGroups,omitempty"`
	Destinations       []string         `json:"destinations,omitempty"`
	DestinationGroups  []IntentGroupRef `json:"destinationGroups,omitempty"`
	NegateSources      bool             `json:"negateSources,omitempty"`
	NegateDestinations bool             `json:"negateDestinations,omitempty"`
}

// IntentGroupRef references a tenant-scoped address group.
type IntentGroupRef struct {
	TenantID string `json:"tenantId"`
	GroupID  string `json:"groupId"`
}

// IntentGroup is a named list of IPv4/IPv6 prefixes.
type IntentGroup struct {
	TenantID string              `json:"tenantId"`
	ID       string              `json:"id"`
	Members  []IntentGroupMember `json:"members"`
}

// IntentGroupMember holds exactly one prefix (or group reference).
type IntentGroupMember struct {
	ID     string          `json:"id"`
	Prefix string          `json:"prefix,omitempty"`
	Group  *IntentGroupRef `json:"group,omitempty"`
}

// ShadowConfig matches the private JSON accepted by `swy-bundle shadow`.
type ShadowConfig struct {
	Scope      domain.NodeRecoveryScope `json:"scope"`
	Authority  string                   `json:"authorityId"`
	Epoch      string                   `json:"epoch"`
	Generation uint64                   `json:"generation"`
	Classes    []ShadowClass            `json:"classes"`
	Report     string                   `json:"report,omitempty"`
	Table      string                   `json:"table,omitempty"`
}

// ShadowClass describes one device/destination-class flow comparison.
type ShadowClass struct {
	Device      string                 `json:"device"`
	Kind        domain.ShadowClassKind `json:"kind"`
	Name        string                 `json:"name"`
	Source      string                 `json:"source"`
	Destination string                 `json:"destination"`
	Candidate   string                 `json:"candidate"`
}

// ReturnRoute records a required static/return route outside the strict
// switchyard.intent.v1 rule schema.
type ReturnRoute struct {
	Node   string `json:"node"`
	Prefix string `json:"prefix"`
	Via    string `json:"via"`
	Device string `json:"device,omitempty"`
	Note   string `json:"note,omitempty"`
}

// NodeRoleSummary captures observed structural facts for one device role.
type NodeRoleSummary struct {
	Node            string   `json:"node"`
	Role            string   `json:"role"`
	BundleProvided  bool     `json:"bundleProvided"`
	DefaultEgress   string   `json:"defaultEgress,omitempty"`
	DefaultGateway  string   `json:"defaultGateway,omitempty"`
	LANDevice       string   `json:"lanDevice,omitempty"`
	LANSubnets      []string `json:"lanSubnets,omitempty"`
	PolicyTables    []string `json:"policyTables,omitempty"`
	FullTunnelCount int      `json:"fullTunnelCount,omitempty"`
	Notes           []string `json:"notes,omitempty"`
}

// MigrationOptions configures BuildMigration.
type MigrationOptions struct {
	Topology          TopologyMode
	TenantID          string
	AuthorityID       string
	Epoch             string
	Generation        uint64
	DownstreamSubnet  string
	DownstreamNextHop string
	// Bundles maps canonical node names (wrtdorm, opnsense, lxc110, ct120)
	// to their parsed export bundles. Missing entries are recorded honestly.
	Bundles map[string]*Bundle
}

// MigrationPlan is the pure output of BuildMigration.
type MigrationPlan struct {
	Topology             TopologyMode            `json:"topology"`
	TenantID             string                  `json:"tenantId"`
	Intent               IntentDocument          `json:"-"`
	IntentJSON           []byte                  `json:"-"`
	IntentSHA256         string                  `json:"intentSha256"`
	Scope                domain.LinuxBlockScope  `json:"scope"`
	InternalDestinations []string                `json:"internalDestinations"`
	ReturnRoutes         []ReturnRoute           `json:"returnRoutes"`
	ShadowConfigs        map[string]ShadowConfig `json:"-"`
	Nodes                []NodeRoleSummary       `json:"nodes"`
	Warnings             []string                `json:"warnings,omitempty"`
	Notes                []string                `json:"notes,omitempty"`
}

// BuildMigration parses the supplied export bundles and produces a valid
// switchyard.intent.v1 JSON document, topology metadata (including
// InternalDestinations and return routes), and per-node shadow configurations.
func BuildMigration(opts MigrationOptions) (*MigrationPlan, error) {
	if len(opts.Bundles) == 0 {
		return nil, fmt.Errorf("%w: at least one export bundle is required", ErrMigrate)
	}
	tenant := strings.TrimSpace(opts.TenantID)
	if tenant == "" {
		tenant = "default"
	}
	authority := strings.TrimSpace(opts.AuthorityID)
	if authority == "" {
		authority = "migration-offline"
	}
	epoch := strings.TrimSpace(opts.Epoch)
	if epoch == "" {
		epoch = "offline-1"
	}
	generation := opts.Generation
	if generation == 0 {
		generation = 1
	}

	downstreamStr := strings.TrimSpace(opts.DownstreamSubnet)
	if downstreamStr == "" {
		downstreamStr = DefaultDownstreamSubnet
	}
	downstreamPrefix, err := netip.ParsePrefix(downstreamStr)
	if err != nil || !downstreamPrefix.Addr().Is4() {
		return nil, fmt.Errorf("%w: invalid downstream subnet %q", ErrMigrate, downstreamStr)
	}
	downstreamPrefix = downstreamPrefix.Masked()

	downstreamHopStr := strings.TrimSpace(opts.DownstreamNextHop)
	if downstreamHopStr == "" {
		downstreamHopStr = DefaultDownstreamNextHop
	}
	downstreamHop, err := netip.ParseAddr(downstreamHopStr)
	if err != nil || !downstreamHop.Is4() {
		return nil, fmt.Errorf("%w: invalid downstream next-hop %q", ErrMigrate, downstreamHopStr)
	}

	mode, err := resolveTopology(opts.Topology, opts.Bundles)
	if err != nil {
		return nil, err
	}

	plan := &MigrationPlan{
		Topology:      mode,
		TenantID:      tenant,
		ShadowConfigs: map[string]ShadowConfig{},
	}

	wrtBundle := opts.Bundles["wrtdorm"]
	opnBundle := opts.Bundles["opnsense"]
	lxcBundle := opts.Bundles["lxc110"]
	ctBundle := opts.Bundles["ct120"]

	wrtInfo := parseLinuxBundle(wrtBundle, "wrtdorm")
	lxcInfo := parseLinuxBundle(lxcBundle, "lxc110")
	ctInfo := parseLinuxBundle(ctBundle, "ct120")
	opnInfo := parseOPNsenseBundle(opnBundle, downstreamPrefix)

	internalPrefixes := collectInternalDestinations(mode, downstreamPrefix, wrtInfo, opnInfo, lxcInfo, ctInfo)
	scope, err := buildBlockScope(internalPrefixes)
	if err != nil {
		return nil, err
	}
	plan.Scope = scope
	for _, p := range scope.InternalDestinations {
		plan.InternalDestinations = append(plan.InternalDestinations, p.String())
	}

	// Build strict switchyard.intent.v1 document.
	doc := buildIntentDocument(tenant, mode, scope.InternalDestinations, wrtInfo, opnInfo, lxcInfo, plan)
	intentBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	intentBytes = append(intentBytes, '\n')
	sum := sha256.Sum256(intentBytes)
	plan.Intent = doc
	plan.IntentJSON = intentBytes
	plan.IntentSHA256 = hex.EncodeToString(sum[:])

	// Build return routes and per-node summaries + shadow configs.
	switch mode {
	case TopologyTwoNode:
		wrtLANDev := wrtInfo.lanDevice
		if wrtLANDev == "" {
			wrtLANDev = "br-lan"
		}
		plan.ReturnRoutes = append(plan.ReturnRoutes, ReturnRoute{
			Node:   "wrtdorm",
			Prefix: downstreamPrefix.String(),
			Via:    downstreamHop.String(),
			Device: wrtLANDev,
			Note:   "downstream transparent L3 OPNsense subnet (un-NATed; icsm-1608)",
		})
		plan.Notes = append(plan.Notes,
			"two-node topology: wrtdorm is the single-site policy router; OPNsense operates as a downstream transparent L3 node without WireGuard or outbound NAT",
			fmt.Sprintf("internalDestinations includes %s with return route via %s on %s", downstreamPrefix, downstreamHop, wrtLANDev),
			"Lingti process routing is intentionally not migrated (2026-12-17 ruling)",
			"domain whitelist DNS-and-traffic binding requires pinned DNS group revisions before production publish",
		)
		plan.Nodes = append(plan.Nodes,
			buildLinuxSummary("wrtdorm", "wrtdorm", wrtBundle != nil, wrtInfo),
			buildOPNsenseSummary(opnBundle != nil, opnInfo, mode),
		)
		if wrtBundle == nil {
			plan.Warnings = append(plan.Warnings, "bundle not provided for wrtdorm; wrtdorm shadow classes will be reported unknown")
		}
		if opnBundle == nil {
			plan.Warnings = append(plan.Warnings, "bundle not provided for opnsense; opnsense shadow classes will be reported unknown")
		}
		plan.ShadowConfigs["wrtdorm"] = buildWRTShadowConfig(tenant, authority, epoch, generation, doc, wrtInfo, downstreamPrefix, mode)
		plan.ShadowConfigs["opnsense"] = buildOPNsenseShadowConfig(tenant, authority, epoch, generation, opnInfo, mode)

	case TopologyFourNode:
		if opnInfo.lanSubnet.IsValid() && lxcInfo.lanGateway.IsValid() {
			lxcLANDev := lxcInfo.lanDevice
			if lxcLANDev == "" {
				lxcLANDev = lxcInfo.defaultDev
			}
			plan.ReturnRoutes = append(plan.ReturnRoutes, ReturnRoute{
				Node:   "lxc110",
				Prefix: opnInfo.lanSubnet.String(),
				Via:    lxcInfo.lanGateway.String(),
				Device: lxcLANDev,
				Note:   "symmetric return route from LXC 110 back to OPNsense LAN (no sloppy state)",
			})
		} else if len(opnInfo.lanSubnets) > 0 {
			gw := "10.30.0.1"
			if len(lxcInfo.defaultGW) > 0 {
				gw = lxcInfo.defaultGW
			}
			plan.ReturnRoutes = append(plan.ReturnRoutes, ReturnRoute{
				Node:   "lxc110",
				Prefix: opnInfo.lanSubnets[0].String(),
				Via:    gw,
				Device: lxcInfo.defaultDev,
				Note:   "symmetric return route placeholder from LXC 110 back to OPNsense LAN (verify gateway on target)",
			})
			plan.Warnings = append(plan.Warnings, "lxc110 return route gateway inferred from default route or placeholder; verify before production cutover")
		}
		plan.Notes = append(plan.Notes,
			"four-node topology: classic dorm wrtdorm + company opnsense + lxc110 + ct120 migration model preserved for full dual-site capability",
			"CT 120 masqueraded WireGuard clients are modelled as an aggregate access role; Switchyard does not manage NAT",
			"Lingti process routing is intentionally not migrated (2026-12-17 ruling)",
		)
		plan.Nodes = append(plan.Nodes,
			buildLinuxSummary("wrtdorm", "wrtdorm", wrtBundle != nil, wrtInfo),
			buildOPNsenseSummary(opnBundle != nil, opnInfo, mode),
			buildLinuxSummary("lxc110", "linux-exit", lxcBundle != nil, lxcInfo),
			buildLinuxSummary("ct120", "ct120", ctBundle != nil, ctInfo),
		)
		for _, pair := range []struct {
			name string
			b    *Bundle
		}{{"wrtdorm", wrtBundle}, {"opnsense", opnBundle}, {"lxc110", lxcBundle}, {"ct120", ctBundle}} {
			if pair.b == nil {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("bundle not provided for %s; %s shadow classes will be reported unknown", pair.name, pair.name))
			}
		}
		plan.ShadowConfigs["wrtdorm"] = buildWRTShadowConfig(tenant, authority, epoch, generation, doc, wrtInfo, downstreamPrefix, mode)
		plan.ShadowConfigs["opnsense"] = buildOPNsenseShadowConfig(tenant, authority, epoch, generation, opnInfo, mode)
		plan.ShadowConfigs["lxc110"] = buildLinuxNodeShadowConfig("lxc110", tenant, authority, epoch, generation, lxcInfo, "eth0")
		plan.ShadowConfigs["ct120"] = buildLinuxNodeShadowConfig("ct120", tenant, authority, epoch, generation, ctInfo, "eth0")
	}

	return plan, nil
}

func resolveTopology(requested TopologyMode, bundles map[string]*Bundle) (TopologyMode, error) {
	switch requested {
	case "", TopologyAuto:
		if bundles["lxc110"] != nil || bundles["ct120"] != nil {
			return TopologyFourNode, nil
		}
		return TopologyTwoNode, nil
	case TopologyTwoNode, TopologyFourNode:
		return requested, nil
	default:
		return "", fmt.Errorf("%w: unsupported topology %q (use auto, two-node, or four-node)", ErrMigrate, requested)
	}
}

// EvaluateIntent evaluates an IntentDocument's ordered rules against a
// source/destination pair and returns the selected egress and matching rule ID.
func EvaluateIntent(doc IntentDocument, src, dst netip.Addr) (string, string, bool) {
	groups := make(map[string][]netip.Prefix, len(doc.Groups))
	for _, g := range doc.Groups {
		var prefixes []netip.Prefix
		for _, m := range g.Members {
			if m.Prefix == "" {
				continue
			}
			if p, err := parseMigrationPrefix(m.Prefix); err == nil {
				prefixes = append(prefixes, p)
			}
		}
		groups[g.ID] = prefixes
	}

	rules := append([]IntentRule(nil), doc.Rules...)
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Order < rules[j].Order })

	for _, r := range rules {
		if !matchAddrSet(src, r.Match.Sources, r.Match.SourceGroups, groups, r.Match.NegateSources) {
			continue
		}
		if !matchAddrSet(dst, r.Match.Destinations, r.Match.DestinationGroups, groups, r.Match.NegateDestinations) {
			continue
		}
		if r.Action.Kind == string(domain.ActionRoute) && r.Action.Egress != "" {
			return r.Action.Egress, r.ID, true
		}
		return "", r.ID, false
	}
	if doc.Default.Kind == string(domain.ActionRoute) && doc.Default.Egress != "" {
		return doc.Default.Egress, "default", true
	}
	return "", "default", false
}

func matchAddrSet(addr netip.Addr, literals []string, refs []IntentGroupRef, groups map[string][]netip.Prefix, negate bool) bool {
	if len(literals) == 0 && len(refs) == 0 {
		return true
	}
	matched := false
	for _, s := range literals {
		if p, err := parseMigrationPrefix(s); err == nil && p.Contains(addr) {
			matched = true
			break
		}
	}
	if !matched {
		for _, ref := range refs {
			for _, p := range groups[ref.GroupID] {
				if p.Contains(addr) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
	}
	if negate {
		return !matched
	}
	return matched
}

func parseMigrationPrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// --- Parsed Linux bundle facts ---

type parsedRule struct {
	pref    uint32
	from    netip.Prefix
	to      netip.Prefix
	iif     string
	fwmark  uint32
	hasMark bool
	table   string
	action  string
}

type parsedRoute struct {
	dst    netip.Prefix
	dev    string
	gw     string
	table  string
	metric uint32
	kind   string
}

type ifaceAddr struct {
	dev    string
	prefix netip.Prefix
	addr   netip.Addr
}

type linuxFacts struct {
	node                  string
	present               bool
	rules                 []parsedRule
	tableDefaults         map[string]parsedRoute
	tablePrefixes         map[string][]parsedRoute
	tableNonUnicastCounts map[string]int
	defaultDev            string
	defaultGW             string
	lanDevice             string
	lanSubnets            []netip.Prefix
	lanGateway            netip.Addr
	wgDevice              string
	wgSubnets             []netip.Prefix
	ifaces                []ifaceAddr
	fullTunnelHosts       []netip.Prefix
	unhealthyTunnels      []string
	tableNames            map[string]string
	notes                 []string
}

func parseLinuxBundle(b *Bundle, node string) linuxFacts {
	facts := linuxFacts{
		node:                  node,
		present:               b != nil,
		tableDefaults:         map[string]parsedRoute{},
		tablePrefixes:         map[string][]parsedRoute{},
		tableNonUnicastCounts: map[string]int{},
		tableNames:            map[string]string{},
	}
	if b == nil {
		return facts
	}

	if rt, ok := b.Text("ip/rt_tables"); ok {
		for _, line := range strings.Split(rt, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				facts.tableNames[fields[0]] = fields[1]
			}
		}
	}

	wgSet := map[string]bool{}
	if text, ok := b.Text("wg/interfaces.txt"); ok {
		for _, name := range strings.Fields(text) {
			wgSet[name] = true
		}
	}

	if text, ok := b.Text("ip/addr4.txt"); ok {
		facts.ifaces = parseIPAddr4(text)
		for _, item := range facts.ifaces {
			name := item.dev
			if name == "lo" {
				continue
			}
			netPrefix := item.prefix.Masked()
			switch {
			case wgSet[name] || strings.HasPrefix(name, "wg"):
				if facts.wgDevice == "" || (!strings.HasPrefix(facts.wgDevice, "wg") && strings.HasPrefix(name, "wg")) {
					facts.wgDevice = name
				}
				facts.wgSubnets = append(facts.wgSubnets, netPrefix)
			case isLANName(name):
				if facts.lanDevice == "" {
					facts.lanDevice = name
				}
				if item.addr.IsPrivate() {
					facts.lanSubnets = append(facts.lanSubnets, netPrefix)
				}
			case item.addr.IsPrivate() && !strings.HasPrefix(name, "tun"):
				if facts.lanDevice == "" {
					facts.lanDevice = name
				}
				facts.lanSubnets = append(facts.lanSubnets, netPrefix)
			}
		}
	}

	if text, ok := b.Text("ip/rule4.txt"); ok {
		facts.rules = parseIPRules4(text)
	}

	if text, ok := b.Text("ip/route4-all.txt"); ok {
		routes := parseIPRoutes4(text)
		for _, r := range routes {
			if r.kind == "blackhole" || r.kind == "unreachable" || r.kind == "prohibit" {
				if r.table != "local" && r.table != "255" && r.dst.Bits() > 0 {
					facts.tableNonUnicastCounts[r.table]++
				}
				continue
			}
			if r.kind != "unicast" || r.dev == "" {
				continue
			}
			if r.dst.Bits() == 0 {
				if prev, exists := facts.tableDefaults[r.table]; !exists || r.metric < prev.metric {
					facts.tableDefaults[r.table] = r
				}
				continue
			}
			// Skip host/connected kernel routes for interface discovery checks
			if r.table == "local" || r.table == "255" {
				continue
			}
			facts.tablePrefixes[r.table] = append(facts.tablePrefixes[r.table], r)
		}
		if def, ok := facts.tableDefaults["main"]; ok {
			facts.defaultDev = def.dev
			facts.defaultGW = def.gw
			if gw, err := netip.ParseAddr(def.gw); err == nil && gw.Is4() {
				facts.lanGateway = gw
			}
		}
	}

	if text, ok := b.Text("ctl/full-tunnel-clients"); ok {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			token := strings.Fields(line)[0]
			if p, err := parseMigrationPrefix(token); err == nil && p.Addr().Is4() {
				facts.fullTunnelHosts = append(facts.fullTunnelHosts, p)
			}
		}
	}

	if text, ok := b.Text("ctl/tun-controller-state.json"); ok {
		var state struct {
			Health map[string]struct {
				OK *bool `json:"ok"`
			} `json:"health"`
		}
		if json.Unmarshal([]byte(text), &state) == nil {
			for _, name := range sortedKeys(state.Health) {
				entry := state.Health[name]
				if entry.OK != nil && !*entry.OK {
					facts.unhealthyTunnels = append(facts.unhealthyTunnels, name)
				}
			}
		}
	}

	if len(facts.lanSubnets) == 0 && len(facts.ifaces) > 0 {
		for _, item := range facts.ifaces {
			if item.dev != "lo" && item.addr.IsPrivate() && !strings.HasPrefix(item.dev, "tun") {
				facts.lanSubnets = append(facts.lanSubnets, item.prefix.Masked())
				if facts.lanDevice == "" {
					facts.lanDevice = item.dev
				}
			}
		}
	}
	return facts
}

func isLANName(name string) bool {
	return name == "br-lan" || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "lan") || name == "bridge0"
}

var reInetLine = regexp.MustCompile(`inet\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})`)

func parseIPAddr4(text string) []ifaceAddr {
	var out []ifaceAddr
	currentDev := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.HasSuffix(fields[0], ":") {
			if _, err := strconv.Atoi(strings.TrimSuffix(fields[0], ":")); err == nil {
				currentDev = strings.SplitN(strings.TrimSuffix(fields[1], ":"), "@", 2)[0]
				continue
			}
		}
		if m := reInetLine.FindStringSubmatch(line); m != nil {
			prefix, err := netip.ParsePrefix(m[1])
			if err != nil || !prefix.Addr().Is4() {
				continue
			}
			dev := currentDev
			// Also support single-line format: "inet 192.168.1.1/24 ... br-lan"
			if dev == "" && len(fields) > 0 {
				last := fields[len(fields)-1]
				if !strings.Contains(last, "/") && !strings.Contains(last, ".") {
					dev = last
				}
			}
			if dev != "" {
				out = append(out, ifaceAddr{dev: dev, prefix: prefix, addr: prefix.Addr()})
			}
		}
	}
	return out
}

func parseIPRules4(text string) []parsedRule {
	var rules []parsedRule
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		prefStr, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		pref, err := strconv.ParseUint(strings.TrimSpace(prefStr), 10, 32)
		if err != nil {
			continue
		}
		r := parsedRule{pref: uint32(pref)}
		fields := strings.Fields(rest)
		for i := 0; i < len(fields); i++ {
			switch fields[i] {
			case "from":
				if i+1 < len(fields) {
					i++
					if fields[i] != "all" {
						if p, err := parseMigrationPrefix(fields[i]); err == nil && p.Addr().Is4() {
							r.from = p
						}
					}
				}
			case "to":
				if i+1 < len(fields) {
					i++
					if fields[i] != "all" {
						if p, err := parseMigrationPrefix(fields[i]); err == nil && p.Addr().Is4() {
							r.to = p
						}
					}
				}
			case "iif":
				if i+1 < len(fields) {
					i++
					r.iif = fields[i]
				}
			case "fwmark":
				if i+1 < len(fields) {
					i++
					val, _, _ := strings.Cut(fields[i], "/")
					if m, err := strconv.ParseUint(val, 0, 32); err == nil {
						r.fwmark = uint32(m)
						r.hasMark = true
					}
				}
			case "lookup":
				if i+1 < len(fields) {
					i++
					r.action = "lookup"
					r.table = fields[i]
				}
			case "unreachable", "blackhole", "prohibit":
				r.action = fields[i]
			}
		}
		if r.action != "" {
			rules = append(rules, r)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].pref < rules[j].pref })
	return rules
}

func parseIPRoutes4(text string) []parsedRoute {
	var routes []parsedRoute
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "nexthop") {
			continue
		}
		fields := strings.Fields(line)
		kind := "unicast"
		i := 0
		switch fields[0] {
		case "unicast", "local", "broadcast", "multicast", "blackhole", "unreachable", "prohibit", "throw", "anycast":
			kind = fields[0]
			i++
		}
		if i >= len(fields) {
			continue
		}
		var dst netip.Prefix
		switch fields[i] {
		case "default":
			dst = netip.MustParsePrefix("0.0.0.0/0")
		default:
			if strings.Contains(fields[i], ":") {
				continue
			}
			p, err := parseMigrationPrefix(fields[i])
			if err != nil || !p.Addr().Is4() {
				continue
			}
			dst = p
		}
		i++
		r := parsedRoute{dst: dst, table: "main", kind: kind}
		for ; i < len(fields); i++ {
			switch fields[i] {
			case "dev":
				if i+1 < len(fields) {
					i++
					r.dev = fields[i]
				}
			case "via":
				if i+1 < len(fields) {
					i++
					r.gw = fields[i]
				}
			case "table":
				if i+1 < len(fields) {
					i++
					r.table = fields[i]
				}
			case "metric", "priority":
				if i+1 < len(fields) {
					i++
					if m, err := strconv.ParseUint(fields[i], 10, 32); err == nil {
						r.metric = uint32(m)
					}
				}
			}
		}
		routes = append(routes, r)
	}
	return routes
}

// --- Parsed OPNsense bundle facts ---

type pfRouteToRule struct {
	iface   string
	target  string
	gateway string
	table   string
}

type opnsenseFacts struct {
	present        bool
	wanDevice      string
	wanGateway     string
	lanDevice      string
	lanSubnet      netip.Prefix
	lanSubnets     []netip.Prefix
	wgInterfaces   []string
	hasOutboundNAT bool
	pfRuleCount    int
	pfRouteTo      []pfRouteToRule
	pfTables       map[string][]netip.Prefix
	notes          []string
}

var (
	rePFRouteTo = regexp.MustCompile(`on\s+([A-Za-z0-9_.-]+).*route-to\s+\(([A-Za-z0-9_.-]+)(?:\s+(\d{1,3}(?:\.\d{1,3}){3}))?\)`)
	rePFToTable = regexp.MustCompile(`to\s+<([A-Za-z0-9_.-]+)>`)
	reBSDAlias  = regexp.MustCompile(`^([A-Za-z0-9_.-]+):\s+flags=`)
	reBSDInet   = regexp.MustCompile(`inet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+netmask\s+0x([0-9a-fA-F]+)`)
)

func parseOPNsenseBundle(b *Bundle, preferredSubnet netip.Prefix) opnsenseFacts {
	facts := opnsenseFacts{
		present:  b != nil,
		pfTables: map[string][]netip.Prefix{},
	}
	if b == nil {
		return facts
	}

	if text, ok := b.Text("net/netstat-route4.txt"); ok {
		for _, raw := range strings.Split(text, "\n") {
			fields := strings.Fields(raw)
			if len(fields) >= 4 && fields[0] == "default" {
				facts.wanGateway = fields[1]
				facts.wanDevice = fields[3]
				break
			}
		}
	}

	if text, ok := b.Text("net/ifconfig.txt"); ok {
		type candidate struct {
			name   string
			prefix netip.Prefix
			score  int
		}
		var candidates []candidate
		cur := ""
		curDesc := ""
		for _, raw := range strings.Split(text, "\n") {
			if m := reBSDAlias.FindStringSubmatch(raw); m != nil {
				cur = m[1]
				curDesc = ""
				continue
			}
			if cur == "" || strings.HasPrefix(cur, "lo") {
				continue
			}
			if trimmed := strings.TrimSpace(raw); strings.HasPrefix(trimmed, "description:") {
				curDesc = strings.ToLower(trimmed)
				continue
			}
			if m := reBSDInet.FindStringSubmatch(raw); m != nil {
				addr, err := netip.ParseAddr(m[1])
				if err != nil || !addr.Is4() {
					continue
				}
				maskVal, err := strconv.ParseUint(m[2], 16, 32)
				if err != nil {
					continue
				}
				ones := countOnes32(uint32(maskVal))
				prefix := netip.PrefixFrom(addr, ones).Masked()
				if cur != facts.wanDevice && !strings.HasPrefix(cur, "wg") && addr.IsPrivate() {
					facts.lanSubnets = append(facts.lanSubnets, prefix)
					score := 1
					if isLANName(cur) {
						score = 2
					}
					if strings.Contains(curDesc, "(lan)") {
						score = 3
					}
					if preferredSubnet.IsValid() && prefix == preferredSubnet {
						score = 4
					}
					candidates = append(candidates, candidate{name: cur, prefix: prefix, score: score})
				}
			}
		}
		bestScore := 0
		for _, c := range candidates {
			if c.score > bestScore {
				bestScore = c.score
				facts.lanDevice = c.name
				facts.lanSubnet = c.prefix
			}
		}
	}

	if text, ok := b.Text("wg/interfaces.txt"); ok {
		for _, f := range strings.Fields(text) {
			facts.wgInterfaces = append(facts.wgInterfaces, f)
		}
	}

	if text, ok := b.Text("pf/nat.txt"); ok {
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "nat ") && !strings.Contains(trimmed, "no nat") {
				facts.hasOutboundNAT = true
				break
			}
		}
	}

	if text, ok := b.Text("pf/rules.txt"); ok {
		for _, raw := range strings.Split(text, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			facts.pfRuleCount++
			if m := rePFRouteTo.FindStringSubmatch(line); m != nil {
				entry := pfRouteToRule{iface: m[1], target: m[2], gateway: m[3]}
				if tm := rePFToTable.FindStringSubmatch(line); tm != nil {
					entry.table = tm[1]
				}
				facts.pfRouteTo = append(facts.pfRouteTo, entry)
			}
		}
	}

	for name, data := range b.Files {
		if !strings.HasPrefix(name, "pf/tables/") || !strings.HasSuffix(name, ".txt") {
			continue
		}
		tableName := strings.TrimSuffix(strings.TrimPrefix(name, "pf/tables/"), ".txt")
		var prefixes []netip.Prefix
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "count=") || strings.HasPrefix(line, "!") {
				continue
			}
			if p, err := parseMigrationPrefix(line); err == nil && p.Addr().Is4() {
				prefixes = append(prefixes, p)
				if len(prefixes) >= 32 {
					break
				}
			}
		}
		if len(prefixes) > 0 {
			facts.pfTables[tableName] = prefixes
		}
	}

	if !facts.hasOutboundNAT && len(facts.wgInterfaces) == 0 {
		facts.notes = append(facts.notes, "observed transparent L3 posture: no outbound NAT rules and no active WireGuard interfaces")
	}
	if facts.hasOutboundNAT {
		facts.notes = append(facts.notes, "outbound NAT rules detected in pf/nat.txt")
	}
	return facts
}

func countOnes32(v uint32) int {
	n := 0
	for v != 0 {
		n += int(v & 1)
		v >>= 1
	}
	return n
}

// --- Intent and Scope builders ---

func collectInternalDestinations(mode TopologyMode, downstream netip.Prefix, wrt linuxFacts, opn opnsenseFacts, lxc linuxFacts, ct linuxFacts) []netip.Prefix {
	var all []netip.Prefix
	if mode == TopologyTwoNode {
		all = append(all, downstream)
	}
	for _, f := range []linuxFacts{wrt, lxc, ct} {
		all = append(all, f.lanSubnets...)
		all = append(all, f.wgSubnets...)
	}
	all = append(all, opn.lanSubnets...)
	// Ensure standard non-overlapping RFC1918 site segments are present only if
	// they do not overlap an already added more-specific subnet (like 192.168.10.0/24).
	if len(all) == 0 {
		all = append(all,
			netip.MustParsePrefix("192.168.1.0/24"),
			downstream,
			netip.MustParsePrefix("10.0.0.0/24"),
		)
	}
	return dedupeNonOverlappingPrefixes(all)
}

func dedupeNonOverlappingPrefixes(in []netip.Prefix) []netip.Prefix {
	clean := make([]netip.Prefix, 0, len(in))
	seen := map[netip.Prefix]bool{}
	for _, p := range in {
		if !p.IsValid() || p.Addr().Is4In6() {
			continue
		}
		m := p.Masked()
		if !seen[m] {
			seen[m] = true
			clean = append(clean, m)
		}
	}
	// Prefer more-specific subnets first so explicit downstream 192.168.10.0/24
	// is never swallowed by a broader supernet like 192.168.0.0/16.
	sort.Slice(clean, func(i, j int) bool {
		if clean[i].Bits() != clean[j].Bits() {
			return clean[i].Bits() > clean[j].Bits()
		}
		return clean[i].Addr().Compare(clean[j].Addr()) < 0
	})
	var out []netip.Prefix
	for _, candidate := range clean {
		overlaps := false
		for _, kept := range out {
			if candidate.Overlaps(kept) {
				overlaps = true
				break
			}
		}
		if !overlaps {
			out = append(out, candidate)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if n := out[i].Addr().Compare(out[j].Addr()); n != 0 {
			return n < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

func buildBlockScope(internal []netip.Prefix) (domain.LinuxBlockScope, error) {
	scope := domain.LinuxBlockScope{
		SchemaVersion:          domain.LinuxBlockScopeVersion,
		InternetDestinations:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		InternalDestinations:   append([]netip.Prefix{}, internal...),
		ManagementDestinations: []netip.Prefix{},
	}
	return scope.Canonical()
}

func buildIntentDocument(tenant string, mode TopologyMode, internal []netip.Prefix, wrt linuxFacts, opn opnsenseFacts, lxc linuxFacts, plan *MigrationPlan) IntentDocument {
	doc := IntentDocument{
		SchemaVersion: IntentSchemaVersion,
		TenantID:      tenant,
		Rules:         []IntentRule{},
		Groups:        []IntentGroup{},
	}

	// Pick primary default egress.
	defaultEgress := wrt.defaultDev
	if defaultEgress == "" && lxc.defaultDev != "" {
		defaultEgress = lxc.defaultDev
	}
	if defaultEgress == "" && opn.wanDevice != "" {
		defaultEgress = opn.wanDevice
	}
	if defaultEgress != "" {
		doc.Default = IntentAction{Kind: string(domain.ActionRoute), Egress: defaultEgress}
	} else {
		doc.Default = IntentAction{Kind: string(domain.ActionBlock)}
		plan.Warnings = append(plan.Warnings, "no default egress could be proven from supplied bundles; intent defaultAction set to block (fail-closed)")
	}

	// Rule 10: Internal destinations (explicitly includes 192.168.10.0/24 in two-node).
	internalEgress := wrt.lanDevice
	if internalEgress == "" {
		if mode == TopologyTwoNode {
			internalEgress = "br-lan"
		} else if lxc.lanDevice != "" {
			internalEgress = lxc.lanDevice
		} else {
			internalEgress = "internal-return"
		}
	}
	if len(internal) > 0 {
		members := make([]IntentGroupMember, 0, len(internal))
		for i, p := range internal {
			members = append(members, IntentGroupMember{
				ID:     fmt.Sprintf("internal-%d", i+1),
				Prefix: p.String(),
			})
		}
		doc.Groups = append(doc.Groups, IntentGroup{
			TenantID: tenant,
			ID:       "internal-destinations",
			Members:  members,
		})
		doc.Rules = append(doc.Rules, IntentRule{
			ID:     "internal-destinations-return",
			Order:  10,
			Match:  IntentMatch{DestinationGroups: []IntentGroupRef{{TenantID: tenant, GroupID: "internal-destinations"}}},
			Action: IntentAction{Kind: string(domain.ActionRoute), Egress: internalEgress},
		})
	}

	// Order counter for extracted rules.
	order := int64(20)
	seenRules := map[string]bool{}
	addRule := func(id string, match IntentMatch, egress string) {
		if egress == "" || seenRules[id] {
			return
		}
		seenRules[id] = true
		doc.Rules = append(doc.Rules, IntentRule{
			ID:     id,
			Order:  order,
			Match:  match,
			Action: IntentAction{Kind: string(domain.ActionRoute), Egress: egress},
		})
		order += 10
	}

	// Extract wrtdorm policy rules in ip-rule preference order.
	sourceFacts := wrt
	if !sourceFacts.present && lxc.present {
		sourceFacts = lxc
	}
	if sourceFacts.present {
		for _, r := range sourceFacts.rules {
			if (r.action == "unreachable" || r.action == "blackhole" || r.action == "prohibit") && r.hasMark {
				plan.Notes = append(plan.Notes, fmt.Sprintf("%s fwmark rule pref=%d (0x%x -> %s) provides fail-closed fallback; requires resolver/nft mark binding in Switchyard", sourceFacts.node, r.pref, r.fwmark, r.action))
				continue
			}
			if r.action != "lookup" || r.table == "local" || r.table == "255" || r.table == "default" || r.table == "253" {
				continue
			}
			// Source-based policy rule (e.g. full-tunnel clients via table 201).
			if r.from.IsValid() && r.table != "main" && r.table != "254" {
				if def, ok := sourceFacts.tableDefaults[r.table]; ok && def.dev != "" {
					ruleID := fmt.Sprintf("policy-%s-pref-%d-src", sourceFacts.node, r.pref)
					addRule(ruleID, IntentMatch{Sources: []string{r.from.String()}}, def.dev)
				}
				continue
			}
			// Non-main unconditional/fwmark table destination prefixes (e.g. table 204 Claude/whitelist).
			if r.table != "main" && r.table != "254" {
				prefixes := filterExternalPrefixes(sourceFacts.tablePrefixes[r.table], internal)
				if len(prefixes) == 0 {
					if r.hasMark {
						plan.Notes = append(plan.Notes, fmt.Sprintf("%s fwmark rule pref=%d (0x%x -> table %s) has no static destination prefixes; requires resolver/nft mark binding in Switchyard", sourceFacts.node, r.pref, r.fwmark, r.table))
					} else if n := sourceFacts.tableNonUnicastCounts[r.table]; n > 0 {
						plan.Notes = append(plan.Notes, fmt.Sprintf("%s policy rule pref=%d (table %s) contains %d non-unicast fail-closed guard routes; requires DNS/domain fail-closed binding in Switchyard", sourceFacts.node, r.pref, r.table, n))
					}
					continue
				}
				byDev := groupPrefixesByDev(prefixes)
				devs := sortedKeys(byDev)
				for _, dev := range devs {
					list := byDev[dev]
					if len(list) == 0 {
						continue
					}
					groupID := fmt.Sprintf("%s-table-%s-%s", sourceFacts.node, sanitizeID(r.table), sanitizeID(dev))
					if groupExists(doc.Groups, groupID) {
						continue
					}
					if len(list) > maxGroupMembersPerTable {
						plan.Warnings = append(plan.Warnings, fmt.Sprintf("table %s dev %s truncated to %d of %d prefixes in intent group %s", r.table, dev, maxGroupMembersPerTable, len(list), groupID))
						list = list[:maxGroupMembersPerTable]
					}
					doc.Groups = append(doc.Groups, makePrefixGroup(tenant, groupID, list))
					addRule(groupID+"-rule", IntentMatch{DestinationGroups: []IntentGroupRef{{TenantID: tenant, GroupID: groupID}}}, dev)
				}
			}
		}

		// Main-table specific routes whose dev differs from defaultDev (e.g. chnroutes/direct pppoe-wan).
		mainPrefixes := filterExternalPrefixes(sourceFacts.tablePrefixes["main"], internal)
		if len(mainPrefixes) > 0 {
			byDev := groupPrefixesByDev(mainPrefixes)
			for _, dev := range sortedKeys(byDev) {
				if dev == defaultEgress {
					continue
				}
				list := byDev[dev]
				if len(list) > maxGroupMembersPerTable {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf("main table dev %s truncated to %d of %d prefixes in intent group", dev, maxGroupMembersPerTable, len(list)))
					list = list[:maxGroupMembersPerTable]
				}
				groupID := fmt.Sprintf("%s-main-%s", sourceFacts.node, sanitizeID(dev))
				if !groupExists(doc.Groups, groupID) {
					doc.Groups = append(doc.Groups, makePrefixGroup(tenant, groupID, list))
					addRule(groupID+"-rule", IntentMatch{DestinationGroups: []IntentGroupRef{{TenantID: tenant, GroupID: groupID}}}, dev)
				}
			}
		}

		for _, name := range sourceFacts.unhealthyTunnels {
			plan.Notes = append(plan.Notes, fmt.Sprintf("%s tunnel %s reported unhealthy (ok=false) in ctl/tun-controller-state.json at export time", sourceFacts.node, name))
		}
	}

	return doc
}

func filterExternalPrefixes(routes []parsedRoute, internal []netip.Prefix) []parsedRoute {
	var out []parsedRoute
	for _, r := range routes {
		if r.dst.Bits() == 0 || r.dev == "" || r.kind != "unicast" {
			continue
		}
		if r.dst.Addr().IsPrivate() || r.dst.Addr().IsLoopback() || r.dst.Addr().IsLinkLocalUnicast() || r.dst.Addr().IsMulticast() {
			continue
		}
		skip := false
		for _, in := range internal {
			if in.Contains(r.dst.Addr()) && in.Bits() <= r.dst.Bits() {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, r)
		}
	}
	return out
}

func groupPrefixesByDev(routes []parsedRoute) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	seen := map[string]map[netip.Prefix]bool{}
	for _, r := range routes {
		if seen[r.dev] == nil {
			seen[r.dev] = map[netip.Prefix]bool{}
		}
		m := r.dst.Masked()
		if !seen[r.dev][m] {
			seen[r.dev][m] = true
			out[r.dev] = append(out[r.dev], m)
		}
	}
	for dev := range out {
		sort.Slice(out[dev], func(i, j int) bool {
			if n := out[dev][i].Addr().Compare(out[dev][j].Addr()); n != 0 {
				return n < 0
			}
			return out[dev][i].Bits() < out[dev][j].Bits()
		})
	}
	return out
}

func makePrefixGroup(tenant, id string, prefixes []netip.Prefix) IntentGroup {
	members := make([]IntentGroupMember, 0, len(prefixes))
	for i, p := range prefixes {
		members = append(members, IntentGroupMember{
			ID:     fmt.Sprintf("m-%d", i+1),
			Prefix: p.String(),
		})
	}
	return IntentGroup{TenantID: tenant, ID: id, Members: members}
}

func groupExists(groups []IntentGroup, id string) bool {
	for _, g := range groups {
		if g.ID == id {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "x"
	}
	return out
}

// --- Summaries & ShadowConfig builders ---

func buildLinuxSummary(node, role string, provided bool, f linuxFacts) NodeRoleSummary {
	s := NodeRoleSummary{
		Node:            node,
		Role:            role,
		BundleProvided:  provided,
		DefaultEgress:   f.defaultDev,
		DefaultGateway:  f.defaultGW,
		LANDevice:       f.lanDevice,
		FullTunnelCount: len(f.fullTunnelHosts),
		Notes:           append([]string(nil), f.notes...),
	}
	for _, p := range f.lanSubnets {
		s.LANSubnets = append(s.LANSubnets, p.String())
	}
	tables := sortedKeys(f.tableDefaults)
	for _, t := range sortedKeys(f.tablePrefixes) {
		if !containsString(tables, t) {
			tables = append(tables, t)
		}
	}
	for _, t := range sortedKeys(f.tableNonUnicastCounts) {
		if !containsString(tables, t) {
			tables = append(tables, t)
		}
	}
	sort.Strings(tables)
	s.PolicyTables = tables
	return s
}

func buildOPNsenseSummary(provided bool, f opnsenseFacts, mode TopologyMode) NodeRoleSummary {
	s := NodeRoleSummary{
		Node:           "opnsense",
		Role:           "opnsense",
		BundleProvided: provided,
		DefaultEgress:  f.wanDevice,
		DefaultGateway: f.wanGateway,
		LANDevice:      f.lanDevice,
		Notes:          append([]string(nil), f.notes...),
	}
	for _, p := range f.lanSubnets {
		s.LANSubnets = append(s.LANSubnets, p.String())
	}
	if mode == TopologyTwoNode {
		s.Notes = append(s.Notes, fmt.Sprintf("managed downstream transparent L3 mode (pf rules observed: %d)", f.pfRuleCount))
	} else {
		s.Notes = append(s.Notes, fmt.Sprintf("classic four-node company firewall mode (pf rules observed: %d, route-to rules: %d)", f.pfRuleCount, len(f.pfRouteTo)))
	}
	return s
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func buildWRTShadowConfig(tenant, authority, epoch string, generation uint64, doc IntentDocument, wrt linuxFacts, downstream netip.Prefix, mode TopologyMode) ShadowConfig {
	cfg := ShadowConfig{
		Scope:      domain.NodeRecoveryScope{TenantID: tenant, NodeID: "wrtdorm", NamespaceID: "main"},
		Authority:  authority,
		Epoch:      epoch,
		Generation: generation,
	}
	lanDev := wrt.lanDevice
	if lanDev == "" {
		lanDev = "br-lan"
	}
	lanSrc := fallbackProbeSource
	if len(wrt.lanSubnets) > 0 {
		lanSrc = pickProbeAddr(wrt.lanSubnets[0], wrt.ifaces)
	}
	seen := map[string]bool{}
	add := func(device string, kind domain.ShadowClassKind, name, src, dst string) {
		key := device + "\x00" + string(kind) + "\x00" + name
		if seen[key] {
			return
		}
		srcAddr, err1 := domain.ParseShadowAddress(src)
		dstAddr, err2 := domain.ParseShadowAddress(dst)
		if err1 != nil || err2 != nil {
			return
		}
		candidate, _, ok := EvaluateIntent(doc, srcAddr, dstAddr)
		if !ok || candidate == "" {
			candidate = "unpublished"
		}
		seen[key] = true
		cfg.Classes = append(cfg.Classes, ShadowClass{
			Device:      device,
			Kind:        kind,
			Name:        name,
			Source:      src,
			Destination: dst,
			Candidate:   candidate,
		})
	}

	// Default external flow from LAN.
	add(lanDev, domain.ShadowClassDefault, "default", lanSrc, defaultExternalProbe)

	// Downstream un-NATed OPNsense subnet probes in two-node topology.
	if mode == TopologyTwoNode {
		dsProbe := pickProbeAddr(downstream, nil)
		add(lanDev, domain.ShadowClassListGroup, "downstream-opnsense-return", lanSrc, dsProbe)
		add(lanDev, domain.ShadowClassDefault, "downstream-opnsense-default", dsProbe, defaultExternalProbe)
	}

	// WireGuard ingress default flow if present.
	if wrt.wgDevice != "" {
		wgSrc := fallbackProbeSource
		if len(wrt.wgSubnets) > 0 {
			wgSrc = pickProbeAddr(wrt.wgSubnets[0], wrt.ifaces)
		}
		add(wrt.wgDevice, domain.ShadowClassDefault, "default", wgSrc, defaultExternalProbe)
	}

	// One probe per intent rule group or source rule.
	groupFirst := map[string]string{}
	for _, g := range doc.Groups {
		for _, m := range g.Members {
			if m.Prefix != "" {
				if p, err := parseMigrationPrefix(m.Prefix); err == nil && p.Addr().Is4() {
					groupFirst[g.ID] = pickProbeAddr(p, nil)
					break
				}
			}
		}
	}
	for _, r := range doc.Rules {
		if r.ID == "internal-destinations-return" {
			continue
		}
		if len(r.Match.Sources) > 0 {
			if p, err := parseMigrationPrefix(r.Match.Sources[0]); err == nil && p.Addr().Is4() {
				add(lanDev, domain.ShadowClassListGroup, r.ID, pickProbeAddr(p, nil), defaultExternalProbe)
			}
			continue
		}
		if len(r.Match.DestinationGroups) > 0 {
			gid := r.Match.DestinationGroups[0].GroupID
			if dst, ok := groupFirst[gid]; ok {
				add(lanDev, domain.ShadowClassListGroup, r.ID, lanSrc, dst)
			}
		}
	}

	return cfg
}

func buildOPNsenseShadowConfig(tenant, authority, epoch string, generation uint64, opn opnsenseFacts, mode TopologyMode) ShadowConfig {
	cfg := ShadowConfig{
		Scope:      domain.NodeRecoveryScope{TenantID: tenant, NodeID: "opnsense", NamespaceID: "main"},
		Authority:  authority,
		Epoch:      epoch,
		Generation: generation,
	}
	lanDev := opn.lanDevice
	if lanDev == "" {
		lanDev = "vtnet1"
	}
	wanDev := opn.wanDevice
	if wanDev == "" {
		wanDev = "vtnet0"
	}
	lanSrc := "192.168.10.100"
	if opn.lanSubnet.IsValid() {
		lanSrc = pickProbeAddr(opn.lanSubnet, nil)
	}
	seen := map[string]bool{}
	add := func(device string, kind domain.ShadowClassKind, name, src, dst, candidate string) {
		key := device + "\x00" + string(kind) + "\x00" + name
		if seen[key] || candidate == "" {
			return
		}
		if _, err := domain.ParseShadowAddress(src); err != nil {
			return
		}
		if _, err := domain.ParseShadowAddress(dst); err != nil {
			return
		}
		seen[key] = true
		cfg.Classes = append(cfg.Classes, ShadowClass{
			Device:      device,
			Kind:        kind,
			Name:        name,
			Source:      src,
			Destination: dst,
			Candidate:   candidate,
		})
	}

	if mode == TopologyTwoNode {
		// In two-node transparent L3 mode, OPNsense forwards LAN flows via its WAN
		// interface to wrtdorm (no PF route-to, no outbound NAT, no WG).
		add(lanDev, domain.ShadowClassDefault, "default", lanSrc, defaultExternalProbe, wanDev)
		return cfg
	}

	// Classic four-node mode: default LAN traffic goes via route-to target (e.g. LXC 110)
	// if observed, otherwise WAN.
	defaultCand := wanDev
	for _, rt := range opn.pfRouteTo {
		if rt.table == "" && rt.target != "" {
			defaultCand = rt.target
			break
		}
	}
	add(lanDev, domain.ShadowClassDefault, "default", lanSrc, defaultExternalProbe, defaultCand)

	// Add table-specific probes from observed route-to rules.
	for _, rt := range opn.pfRouteTo {
		if rt.table == "" {
			continue
		}
		prefixes := opn.pfTables[rt.table]
		dst := defaultExternalProbe
		if len(prefixes) > 0 {
			dst = pickProbeAddr(prefixes[0], nil)
		}
		dev := rt.iface
		if dev == "" {
			dev = lanDev
		}
		add(dev, domain.ShadowClassListGroup, "pf-table-"+sanitizeID(rt.table), lanSrc, dst, rt.target)
	}
	return cfg
}

func buildLinuxNodeShadowConfig(node, tenant, authority, epoch string, generation uint64, f linuxFacts, fallbackDev string) ShadowConfig {
	cfg := ShadowConfig{
		Scope:      domain.NodeRecoveryScope{TenantID: tenant, NodeID: node, NamespaceID: "main"},
		Authority:  authority,
		Epoch:      epoch,
		Generation: generation,
	}
	dev := f.lanDevice
	if dev == "" {
		dev = f.wgDevice
	}
	if dev == "" {
		dev = fallbackDev
	}
	src := fallbackProbeSource
	if len(f.lanSubnets) > 0 {
		src = pickProbeAddr(f.lanSubnets[0], f.ifaces)
	} else if len(f.wgSubnets) > 0 {
		src = pickProbeAddr(f.wgSubnets[0], f.ifaces)
	}
	cand := f.defaultDev
	if cand == "" {
		cand = "unpublished"
	}
	cfg.Classes = append(cfg.Classes, ShadowClass{
		Device:      dev,
		Kind:        domain.ShadowClassDefault,
		Name:        "default",
		Source:      src,
		Destination: defaultExternalProbe,
		Candidate:   cand,
	})
	return cfg
}

func pickProbeAddr(prefix netip.Prefix, ifaces []ifaceAddr) string {
	m := prefix.Masked()
	if !m.IsValid() || !m.Addr().Is4() {
		return fallbackProbeSource
	}
	if m.Bits() == 32 {
		return m.Addr().String()
	}
	occupied := map[netip.Addr]bool{}
	for _, it := range ifaces {
		occupied[it.addr] = true
	}
	raw := m.Addr().As4()
	base := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
	size := uint32(1) << uint(32-m.Bits())
	for _, offset := range []uint32{100, 50, 10, 2, 1} {
		if offset >= size {
			continue
		}
		if offset == size-1 && size > 2 {
			continue
		}
		cand := uint32ToAddr(base + offset)
		if !occupied[cand] {
			if _, err := domain.ParseShadowAddress(cand.String()); err == nil {
				return cand.String()
			}
		}
	}
	return m.Addr().Next().String()
}

func uint32ToAddr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
