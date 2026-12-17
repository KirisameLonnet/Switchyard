package domain

import "net/netip"

// OpenWrtPolicyProgram reuses the resolved multi-ingress, multi-egress routing
// program. The adapter persists both chains through one native fw4 include;
// allowed traffic returns to the operator's ordinary firewall decisions.
type OpenWrtPolicyProgram struct {
	SchemaVersion string              `json:"schemaVersion"`
	Lease         OpenWrtForwardLease `json:"lease"`
	Routing       LinuxRoutedProgram  `json:"routing"`
	Scope         *LinuxBlockScope    `json:"scope,omitempty"`
	RemovalOf     string              `json:"removalOf,omitempty"`
	DNS           *OpenWrtDNSPolicy   `json:"dns,omitempty"`
	// Local is the node's own OUTPUT classification. It reuses the routing
	// program's selector groups, so one switch moves forwarded and local
	// traffic together.
	Local *LinuxLocalPolicy `json:"local,omitempty"`
}

const OpenWrtPolicyProgramVersion = "switchyard.openwrt-policy.v2"

// OpenWrtDNSPolicy fixes one resolver ingress and the exact group revisions
// used to narrow independently verified packet classes. Each source is a
// registered individual device as seen by the resolver.
type OpenWrtDNSPolicy struct {
	Gate             *OpenWrtDNSGate   `json:"gate,omitempty"`
	Scope            DNSResolverScope  `json:"scope"`
	IngressDevice    string            `json:"ingressDevice"`
	ResponseSequence string            `json:"responseSequence"`
	ClientNetworks   []netip.Prefix    `json:"clientNetworks"`
	TimeoutSeconds   uint32            `json:"timeoutSeconds"`
	Group            DNSDomainGroup    `json:"group"`
	Routes           []LinuxDNSBinding `json:"routes"`
	AdditionalGroups []DNSDomainGroup  `json:"additionalGroups,omitempty"`
	RuleOrder        []string          `json:"ruleOrder,omitempty"`
}

// MaxOpenWrtDNSRules is the compiler's hard ceiling. A node publishes the
// capacity it measured in OpenWrtDNSCapacity and the compiler refuses a policy
// above that measured value, so this constant is only a work bound.
const MaxOpenWrtDNSRules = 64

// MaxOpenWrtDNSGroups bounds the independent domain groups one resolver
// profile may carry. fw4 creates two sets per group, so the bound also keeps
// the native fragment inside MaxOpenWrtFW4Fragment.
const MaxOpenWrtDNSGroups = 32

// OpenWrtDNSCapacity is the measured OpenWrt DNS capacity a node declares.
// The compiler never plans above it; a larger policy is rejected explicitly
// instead of being truncated or silently degraded.
type OpenWrtDNSCapacity struct {
	Rules  uint32 `json:"rules"`
	Groups uint32 `json:"groups"`
}

// Valid reports a capacity the compiler can plan against.
func (c OpenWrtDNSCapacity) Valid() bool {
	return c.Rules > 0 && c.Rules <= MaxOpenWrtDNSRules && c.Groups > 0 && c.Groups <= MaxOpenWrtDNSGroups
}

func (p OpenWrtDNSPolicy) DomainGroups() []DNSDomainGroup {
	return append([]DNSDomainGroup{p.Group}, p.AdditionalGroups...)
}

// OpenWrtDNSResolverProfile binds a provisioned resolver hook to the native
// preparation scope. The user selects the domain group in the browser.
type OpenWrtDNSResolverProfile struct {
	Gate             *OpenWrtDNSGate  `json:"gate,omitempty"`
	Scope            DNSResolverScope `json:"scope"`
	IngressDevice    string           `json:"ingressDevice"`
	ResponseSequence string           `json:"responseSequence"`
	TimeoutSeconds   uint32           `json:"timeoutSeconds"`
}

// OpenWrtDNSGate binds the Go answer gate to existing local recursive servers.
// Forwarders are explicitly aggregated resolvers, never recovered client IDs.
// Address sets still classify the original packets at their native ingress.
type OpenWrtDNSGate struct {
	Listen            netip.AddrPort `json:"listen"`
	Upstream          netip.AddrPort `json:"upstream"`
	ProtectedUpstream netip.AddrPort `json:"protectedUpstream"`
	Forwarders        []netip.Addr   `json:"forwarders,omitempty"`
	// UpstreamBindings pin ProtectedUpstream queries of a domain class to that
	// class's traffic egress. A class without a binding keeps the host path.
	UpstreamBindings []DNSClassUpstreamBinding `json:"upstreamBindings,omitempty"`
	// UpstreamSink is required with UpstreamBindings.
	UpstreamSink *DNSClassSink `json:"upstreamSink,omitempty"`
}

type OpenWrtDNSPreparation struct {
	ConfigFilename  string `json:"configFilename"`
	ConfigDigest    string `json:"configSha256"`
	OriginalDigest  string `json:"originalSha256"`
	CandidateDigest string `json:"candidateSha256"`
}
