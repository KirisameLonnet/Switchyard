package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"crypto/sha256"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// profile is one policy node of the replica: where its managed client enters,
// which native interface each exit leaves through, and how it is compiled.
type profile struct {
	Name    string
	Compile string // "openwrt" or "linux"
	Table   string
	Ingress string
	Source  netip.Prefix
	// Exits maps an egress key to its native interface and next hop.
	Exits map[string]exitPath
	// Hook chains the lease requires. The lab creates them; production
	// registration (UCI include on OpenWrt) creates them on a real node.
	HookForward, HookPrerouting string
}

type exitPath struct {
	Interface string
	Gateway   netip.Addr
}

// egressSlots gives every egress its own mark, table and priorities.
var egressSlots = map[string]domain.LinuxMeshSlot{
	"chn":     {Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81},
	"steam":   {Mark: 0x20000, Mask: 0xff0000, Table: 10002, LookupPriority: 82, TerminalPriority: 83},
	"apple":   {Mark: 0x30000, Mask: 0xff0000, Table: 10003, LookupPriority: 84, TerminalPriority: 85},
	"default": {Mark: 0x40000, Mask: 0xff0000, Table: 10004, LookupPriority: 86, TerminalPriority: 87},
}

var egressOrder = []string{"chn", "steam", "apple", "default"}

func profiles() map[string]profile {
	return map[string]profile{
		// The dorm ImmortalWrt guest: fw4 table, GRE tunnels tun0/1/4/5.
		"openwrt": {Name: "openwrt", Compile: "openwrt", Table: "fw4", Ingress: "br-lan",
			Source: netip.MustParsePrefix("10.20.0.11/32"),
			Exits: map[string]exitPath{
				"chn":     {"tun0", netip.MustParseAddr("172.30.0.1")},
				"steam":   {"tun1", netip.MustParseAddr("172.30.1.1")},
				"apple":   {"tun4", netip.MustParseAddr("172.30.4.1")},
				"default": {"tun5", netip.MustParseAddr("172.30.5.1")},
			},
			HookForward: "swy_hook_fwd", HookPrerouting: "swy_hook_pre"},
		// A plain Linux policy router built in its own namespace.
		"linux": {Name: "linux", Compile: "linux", Table: "swylab", Ingress: "lan",
			Source: netip.MustParsePrefix("10.77.0.2/32"),
			Exits: map[string]exitPath{
				"chn":     {"x0", netip.MustParseAddr("198.18.77.2")},
				"steam":   {"x1", netip.MustParseAddr("198.18.77.6")},
				"apple":   {"x4", netip.MustParseAddr("198.18.77.10")},
				"default": {"x5", netip.MustParseAddr("198.18.77.14")},
			},
			HookForward: "swy_hook_fwd", HookPrerouting: "swy_hook_pre"},
	}
}

const (
	labTenant = "tenant"
	labNode   = "node"
	labNS     = "root"
	// The lease identifiers the compiled chains carry.
	forwardLease = "roles"
)

func labScope() domain.LinuxBlockScope {
	return domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
		InternetDestinations:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		InternalDestinations:   []netip.Prefix{},
		ManagementDestinations: []netip.Prefix{}}
}

// compileProgram builds the routed program for one list version through the
// production compiler. fwdDigest and preDigest are the leased base chains'
// digests; the first call passes empty placeholders to learn the chain names.
func compileProgram(p profile, lists []listSpec, nftVersion, fwdDigest, preDigest string) (domain.LinuxRoutedProgram, error) {
	var empty domain.LinuxRoutedProgram
	if fwdDigest == "" {
		fwdDigest = strings.Repeat("a", 64)
	}
	if preDigest == "" {
		preDigest = strings.Repeat("b", 64)
	}
	switch p.Compile {
	case "openwrt":
		return compileOpenWrtProfile(p, lists, nftVersion, fwdDigest, preDigest)
	case "linux":
		return compileLinuxProfile(p, lists, nftVersion, fwdDigest, preDigest)
	}
	return empty, fmt.Errorf("unknown compile profile %q", p.Compile)
}

func labPolicy(lists []listSpec) domain.Policy {
	def := domain.Action{Kind: domain.ActionRoute, Egress: "default"}
	policy := domain.Policy{Default: &def}
	for i, l := range lists {
		policy.Rules = append(policy.Rules, domain.Rule{ID: l.Name, Order: int64(i + 1),
			Match:  domain.Match{Destinations: l.Prefixes},
			Action: domain.Action{Kind: domain.ActionRoute, Egress: l.Exit}})
	}
	return policy
}

func compileOpenWrtProfile(p profile, lists []listSpec, nftVersion, fwdDigest, preDigest string) (domain.LinuxRoutedProgram, error) {
	scope := labScope()
	model := compiler.OpenWrtPolicyModel{
		NodeID: labNode, NamespaceID: labNS, OwnerTenant: labTenant,
		Distribution: "ImmortalWrt", SystemVersion: "24.10.4", Target: "x86/64", NFTVersion: nftVersion,
		Lease: domain.OpenWrtForwardLease{LeaseID: forwardLease, NetworkInterface: "lan"}, Scope: &scope,
		ForwardingBaseDigest: fwdDigest, ClassifierBaseDigest: preDigest,
		Sources: []domain.LinuxForwardBlock{{SubjectID: "dorm-client", Interface: p.Ingress, Source: p.Source}},
	}
	for _, key := range egressOrder {
		slot, exit := egressSlots[key], p.Exits[key]
		model.Egresses = append(model.Egresses, compiler.OpenWrtPolicyEgress{ID: key, LeaseID: key,
			Interface: exit.Interface, Gateway: exit.Gateway, Mark: slot.Mark, Mask: slot.Mask, Table: slot.Table,
			LookupPriority: slot.LookupPriority, TerminalPriority: slot.TerminalPriority, MaxPacketBytes: 1380})
	}
	program, err := compiler.CompileOpenWrtPolicyProgram(labTenant, labPolicy(lists), model)
	if err != nil {
		return domain.LinuxRoutedProgram{}, err
	}
	return program.Routing, nil
}

func compileLinuxProfile(p profile, lists []listSpec, nftVersion, fwdDigest, preDigest string) (domain.LinuxRoutedProgram, error) {
	var empty domain.LinuxRoutedProgram
	scope := labScope()
	node := domain.NodeRecoveryScope{TenantID: labTenant, NodeID: labNode, NamespaceID: labNS}
	body, err := json.Marshal(map[string]any{
		"schemaVersion": "switchyard.intent.v1", "tenantId": labTenant,
		"defaultAction": map[string]any{"kind": "route", "egress": "default"},
		"addressGroups": []any{}, "rules": linuxRuleBody(lists)})
	if err != nil {
		return empty, err
	}
	sum := sha256.Sum256(body)
	policyRef := domain.RoleBindingPolicy{TenantID: labTenant, ResourceID: "lab-policy", Revision: 1, Digest: hex.EncodeToString(sum[:])}
	intent := domain.RoleBindingIntent{
		SchemaVersion: domain.RoleBindingIntentVersion, Managed: true,
		Subject: domain.RoleBindingSubject{TenantID: labTenant, NodeID: labNode, IngressPointID: p.Ingress, SubjectID: "lnode-client"},
		Policy:  &policyRef,
		Management: &domain.RoleBindingManagement{
			Interface: domain.InventoryInterfaceReference{
				Scope:       domain.InventoryObservationScope{NodeRecoveryScope: node, IngressPointID: p.Ingress},
				Source:      domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: p.Ingress},
				InterfaceID: p.Ingress},
			ConfirmationRevision: 1, Visibility: domain.SubjectIndividual,
			InternetDestinations: scope.InternetDestinations, InternalDestinations: scope.InternalDestinations,
			ManagementDestinations: scope.ManagementDestinations},
	}
	digest, err := intent.Digest()
	if err != nil {
		return empty, err
	}
	binding := compiler.DevicePolicyBinding{
		Version:      domain.RoleBindingVersion{Revision: 1, Digest: digest, Intent: intent},
		NativeDevice: p.Ingress, NativeInterfaceKey: p.Ingress, Sources: []netip.Prefix{p.Source},
		Policy: domain.Snapshot{Kind: domain.SnapshotIntent, Version: compiler.RoleBindingPolicySnapshotVersion(policyRef),
			Digest: policyRef.Digest, Content: body},
	}
	deployment, err := compiler.ComposeDevicePolicyDeployment(node, []compiler.DevicePolicyBinding{binding}, nil)
	if err != nil {
		return empty, errors.Join(errors.New("compose device policy"), err)
	}
	model := compiler.LinuxDevicePolicyModel{Scope: node, Destinations: scope, NFTVersion: nftVersion,
		Prerouting: domain.LinuxRouteChain{Table: p.Table, Chain: "swy_" + forwardLease + "_cls", LeaseID: forwardLease + "_cls", BaseDigest: preDigest},
		Forwarding: domain.LinuxRouteChain{Table: p.Table, Chain: "swy_" + forwardLease, LeaseID: forwardLease, BaseDigest: fwdDigest},
		Sources:    []domain.LinuxForwardBlock{{SubjectID: "lnode-client", Interface: p.Ingress, Source: p.Source}},
	}
	for _, key := range egressOrder {
		exit := p.Exits[key]
		model.Egresses = append(model.Egresses, compiler.LinuxDevicePolicyEgress{ID: key, LeaseID: key,
			Interface: exit.Interface, Family: domain.PathIPv4, Gateway: exit.Gateway, Slot: egressSlots[key], MaxPacketBytes: 1380})
	}
	return compiler.CompileLinuxDevicePolicyProgram(deployment, model)
}

func linuxRuleBody(lists []listSpec) []any {
	rules := make([]any, 0, len(lists))
	for i, l := range lists {
		dest := make([]string, 0, len(l.Prefixes))
		for _, prefix := range l.Prefixes {
			dest = append(dest, prefix.String())
		}
		rules = append(rules, map[string]any{"id": l.Name, "order": i + 1,
			"match":  map[string]any{"destinations": dest},
			"action": map[string]any{"kind": "route", "egress": l.Exit}})
	}
	return rules
}
