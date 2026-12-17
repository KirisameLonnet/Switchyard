//go:build linux

package linuxnft

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func pairBatchProgram(t *testing.T, member string) domain.LinuxRoutedProgram {
	t.Helper()
	prefixes := []netip.Prefix{netip.MustParsePrefix(member), netip.MustParsePrefix("11.0.6.0/24")}
	name, err := compiler.LinuxRoutedAddressSetName(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return domain.LinuxRoutedProgram{
		NodeID: "node", NamespaceID: "root", NFTVersion: "1.1.7", GuardNextHop: true,
		Prerouting: domain.LinuxRouteChain{Table: "owned", Chain: "classify", LeaseID: "classify", BaseDigest: strings.Repeat("a", 64)},
		Forwarding: domain.LinuxRouteChain{Table: "owned", Chain: "guard", LeaseID: "guard", BaseDigest: strings.Repeat("b", 64)},
		ManagedSources: []domain.LinuxForwardBlock{
			{SubjectID: "role", Interface: "lan", Source: netip.MustParsePrefix("10.64.10.11/32")}},
		Routes: []domain.LinuxRouteSelection{{
			SubjectID: "role", RuleID: "chnroutes", EgressID: "direct", EgressLeaseID: "direct",
			Source: netip.MustParseAddr("10.64.10.11"), Ingress: "lan", Egress: "eth1",
			Gateway: netip.MustParseAddr("198.51.100.1"), DestinationSet: name,
			Mark: 0x10000, Mask: 0xff0000, Table: 10001, LookupPriority: 80, TerminalPriority: 81, MaxPacketBytes: 1380}},
		AddressSets: []domain.LinuxRoutedAddressSet{{Name: name, Prefixes: prefixes}},
		DevicePolicy: &domain.LinuxRoutedDevicePolicy{Scope: domain.LinuxBlockScope{
			SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}},
	}
}

// A replaced set is deleted after both chains stop referencing it. Deleting it
// in the guard part of the joined batch, while the classifier still held rules
// that name it, made the kernel refuse the whole transaction (EBUSY) on the
// replica; the deletion must be the last operation before the batch ends.
func TestJoinedPairBatchDeletesReplacedSetsLast(t *testing.T) {
	before := pairBatchProgram(t, "11.0.0.0/24")
	after := pairBatchProgram(t, "11.0.4.0/24")
	if before.AddressSets[0].Name == after.AddressSets[0].Name {
		t.Fatal("fixture sets must differ")
	}
	after.StaleAddressSets = staleAddressSets(before, after)
	if len(after.StaleAddressSets) != 1 {
		t.Fatalf("expected one stale set, got %v", after.StaleAddressSets)
	}
	if _, _, rerr := compiler.RenderLinuxHostRouteNFT(after); rerr != nil {
		t.Fatal("render", rerr)
	}
	batch, err := joinedPairBatch(7, after, "", after, "")
	if err != nil {
		t.Fatal(err)
	}
	last := len(batch) - 1
	if batch[0].Header.Type != unix.NFNL_MSG_BATCH_BEGIN || batch[last].Header.Type != unix.NFNL_MSG_BATCH_END {
		t.Fatal("joined batch must have exactly one begin first and one end last")
	}
	deletes, lastRule := 0, -1
	for i, message := range batch {
		switch message.Header.Type {
		case nftMessageType(unix.NFT_MSG_DELSET):
			deletes++
			if i != last-1 {
				t.Fatalf("set deletion at %d, want %d (just before the end)", i, last-1)
			}
		case nftMessageType(unix.NFT_MSG_NEWRULE), nftMessageType(unix.NFT_MSG_DELRULE):
			lastRule = i
		case unix.NFNL_MSG_BATCH_BEGIN, unix.NFNL_MSG_BATCH_END:
			if i != 0 && i != last {
				t.Fatalf("stray batch boundary at %d", i)
			}
		}
	}
	if deletes != 1 || lastRule > last-2 {
		t.Fatalf("deletes=%d lastRule=%d last=%d", deletes, lastRule, last)
	}
}
