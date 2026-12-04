package opnsense

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func testDnsmasqPFBinding() DnsmasqPFBinding {
	return DnsmasqPFBinding{Scope: domain.DNSResolverScope{Node: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "opnsense", NamespaceID: "root"},
		IngressPointID: "lan", ResolverID: "dnsmasq-lan", Generation: 2}, IngressDevice: "igc1", IdleTimeout: time.Hour}
}

func testDnsmasqPFGroup(t *testing.T, id string, include, exclude []domain.DNSDomainPattern) domain.DNSDomainGroup {
	t.Helper()
	matcher, err := compiler.NewDNSDomainMatcher(domain.DNSDomainGroup{Version: domain.DNSGroupVersion{
		TenantID: "tenant", LibraryID: "routes", GroupID: id, Revision: 1}, Include: include, Exclude: exclude})
	if err != nil {
		t.Fatal(err)
	}
	return matcher.Group()
}

func dnsSuffix(name string) domain.DNSDomainPattern {
	return domain.DNSDomainPattern{Name: name, Kind: domain.DNSSuffix}
}

func TestDnsmasqPFGeneratesNativeSuffixAliasUnion(t *testing.T) {
	binding := testDnsmasqPFBinding()
	broad := testDnsmasqPFGroup(t, "global", []domain.DNSDomainPattern{dnsSuffix("example.test")}, nil)
	narrow := testDnsmasqPFGroup(t, "service", []domain.DNSDomainPattern{dnsSuffix("app.example.test")}, nil)
	plan, err := CompileDnsmasqPFPlan(binding, []domain.DNSDomainGroup{narrow, broad})
	if err != nil {
		t.Fatal(err)
	}
	aliases := plan.Aliases()
	if len(aliases) != 2 || len(aliases[0].Name) != 31 || len(aliases[1].Name) != 31 {
		t.Fatalf("unexpected aliases: %#v", aliases)
	}
	want := "ipset=/app.example.test/" + aliases[0].Name + "," + aliases[1].Name + "\n"
	if !strings.Contains(string(plan.Include()), want) {
		t.Fatalf("longest native pattern did not retain both groups:\n%s", plan.Include())
	}
	reversed, err := CompileDnsmasqPFPlan(binding, []domain.DNSDomainGroup{broad, narrow})
	if err != nil || !bytes.Equal(reversed.Include(), plan.Include()) || !slices.Equal(reversed.Aliases(), plan.Aliases()) {
		t.Fatalf("include depends on caller ordering: %v", err)
	}
	binding.Scope.Generation++
	rebound, err := CompileDnsmasqPFPlan(binding, []domain.DNSDomainGroup{broad, narrow})
	if err != nil || rebound.IncludePath() != plan.IncludePath() || slices.ContainsFunc(aliases, func(a DnsmasqPFAlias) bool {
		return a.Name == rebound.Aliases()[0].Name || a.Name == rebound.Aliases()[1].Name
	}) {
		t.Fatalf("resolver reset reused a prior alias: %v", err)
	}
	if binary := os.Getenv("SWITCHYARD_TEST_DNSMASQ_BINARY"); binary != "" {
		cmd := exec.CommandContext(t.Context(), binary, "--test", "--conf-file=/dev/stdin")
		cmd.Stdin = bytes.NewReader(plan.Include())
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("installed dnsmasq syntax check: %s, %v", output, err)
		}
	}
}

func TestDnsmasqPFDoesNotBroadenExactOrExcludedNames(t *testing.T) {
	binding := testDnsmasqPFBinding()
	exact := testDnsmasqPFGroup(t, "exact", []domain.DNSDomainPattern{{Kind: domain.DNSExactName, Name: "app.example.test"}}, nil)
	if _, err := CompileDnsmasqPFPlan(binding, []domain.DNSDomainGroup{exact}); !errors.Is(err, ErrDnsmasqPFDomainMatch) {
		t.Fatalf("exact domain was widened to a suffix: %v", err)
	}
	broad := testDnsmasqPFGroup(t, "global", []domain.DNSDomainPattern{dnsSuffix("example.test")}, []domain.DNSDomainPattern{dnsSuffix("app.example.test")})
	if _, err := CompileDnsmasqPFPlan(binding, []domain.DNSDomainGroup{broad}); !errors.Is(err, ErrDnsmasqPFDomainMatch) {
		t.Fatalf("excluded subtree inherited broad alias: %v", err)
	}
	narrow := testDnsmasqPFGroup(t, "service", []domain.DNSDomainPattern{dnsSuffix("app.example.test")}, nil)
	plan, err := CompileDnsmasqPFPlan(binding, []domain.DNSDomainGroup{broad, narrow})
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range plan.Aliases() {
		domain := "example.test"
		if alias.Group.GroupID == "service" {
			domain = "app.example.test"
		}
		if !strings.Contains(string(plan.Include()), "ipset=/"+domain+"/"+alias.Name+"\n") {
			t.Fatalf("native excluded ownership differed:\n%s", plan.Include())
		}
	}
}

func TestDnsmasqPFRequiresOwnedIdleAliasesAndExistingIngress(t *testing.T) {
	binding := testDnsmasqPFBinding()
	group := testDnsmasqPFGroup(t, "global", []domain.DNSDomainPattern{dnsSuffix("example.test")}, nil)
	plan, err := CompileDnsmasqPFPlan(binding, []domain.DNSDomainGroup{group})
	if err != nil {
		t.Fatal(err)
	}
	alias := plan.Aliases()[0]
	main := []byte("port=53\ninterface=igc1\nexcept-interface=lo0\nconf-dir=/usr/local/etc/dnsmasq.conf.d,*.conf\nserver=127.0.0.1#53053\n")
	good := map[string][]byte{dnsmasqPFConfig: main, plan.IncludePath(): plan.Include(), dnsmasqPFIncludes + "operator.conf": []byte("ipset=/other.test/operator_dns\n")}
	if err := validateDnsmasqPFConfig(plan, good); err != nil {
		t.Fatal(err)
	}
	for _, unowned := range []string{
		"ipset=/app.example.test/operator_dns", "ipset=/other.test/" + alias.Name, "ipset=/#/operator_dns", "interface=igc2", "listen-address=0.0.0.0", "conf-file=/tmp/foreign.conf",
	} {
		good[dnsmasqPFIncludes+"operator.conf"] = []byte(unowned)
		if err := validateDnsmasqPFConfig(plan, good); !errors.Is(err, ErrDnsmasqPF) {
			t.Fatalf("unowned or ambiguous native setting accepted: %q, %v", unowned, err)
		}
	}
	delete(good, dnsmasqPFIncludes+"operator.conf")
	good[plan.IncludePath()] = append(plan.Include(), []byte("port=54\n")...)
	if err := validateDnsmasqPFConfig(plan, good); !errors.Is(err, ErrDnsmasqPF) {
		t.Fatalf("foreign directive accepted in owned file: %v", err)
	}
	xml := []byte(fmt.Sprintf(`<opnsense><OPNsense><Firewall><Alias><aliases><alias uuid="c9c5412e-afae-4646-b17a-a0bf7dd39abf"><name>%s</name><enabled>1</enabled><type>external</type><expire>3600</expire><content/><description>%s</description></alias></aliases></Alias></Firewall></OPNsense></opnsense>`, alias.Name, alias.Description))
	cron := []byte(fmt.Sprintf("0,15,30,45 * * * * /sbin/pfctl -t '%s' -T expire '3600'\n", alias.Name))
	tables := "-pa----\t" + alias.Name + "\n\tAddresses: 0\n"
	if _, err := inspectDnsmasqPFAliases(plan, xml, cron, tables, dnsmasqPFAliasRead{}); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectDnsmasqPFAliases(plan, xml, nil, tables, dnsmasqPFAliasRead{}); !errors.Is(err, ErrDnsmasqPF) {
		t.Fatalf("missing idle pruning accepted: %v", err)
	}
	foreign := bytes.ReplaceAll(xml, []byte(alias.Description), []byte("operator alias"))
	if _, err := inspectDnsmasqPFAliases(plan, foreign, cron, tables, dnsmasqPFAliasRead{}); !errors.Is(err, ErrDnsmasqPF) {
		t.Fatalf("unowned external alias accepted: %v", err)
	}
	names := []string{alias.Name}
	empty := []byte("<opnsense/>")
	prospective, err := inspectDnsmasqPFAliases(plan, empty, nil, "", dnsmasqPFAliasRead{allowMissing: names})
	if err != nil || len(prospective.missing) != 1 || prospective.missing[0] != alias.Name {
		t.Fatalf("a vacant native identity was not prepared: %+v %v", prospective, err)
	}
	if _, err := inspectDnsmasqPFAliases(plan, empty, nil, tables, dnsmasqPFAliasRead{allowMissing: names}); !errors.Is(err, ErrDnsmasqPF) {
		t.Fatalf("an undeclared live table could be claimed: %v", err)
	}
	owned := bytes.ReplaceAll(xml, []byte("c9c5412e-afae-4646-b17a-a0bf7dd39abf"), []byte(dnsmasqPFProvisionedUUID(alias)))
	active, err := inspectDnsmasqPFAliases(plan, owned, cron, tables, dnsmasqPFAliasRead{exclude: names})
	if err != nil || len(active.missing) != 0 || active.digest != prospective.digest {
		t.Fatalf("installing the approved alias changed its baseline: %+v %v", active, err)
	}
}

func TestDnsmasqPFAliasReadbackReportsIdleWithoutFabricatedDeadlines(t *testing.T) {
	group := testDnsmasqPFGroup(t, "global", []domain.DNSDomainPattern{dnsSuffix("example.test")}, nil)
	plan, err := CompileDnsmasqPFPlan(testDnsmasqPFBinding(), []domain.DNSDomainGroup{group})
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC()
	alias := plan.Aliases()[0]
	sets, err := decodeDnsmasqPFTable("   192.0.2.42\n   2001:db8::42/128\n", plan, alias, 2, stamp)
	if err != nil || len(sets) != 2 || len(sets[0].Members) != 1 || len(sets[1].Members) != 1 ||
		sets[0].Key.Family != domain.PathIPv4 || sets[1].Key.Family != domain.PathIPv6 || sets[1].Members[0].Address != netip.MustParseAddr("2001:db8::42") {
		t.Fatalf("unexpected native address families: %#v, %v", sets, err)
	}
	for _, set := range sets {
		if set.Expiry != domain.DNSExpiryIdle || !set.Members[0].ExpiresAt.IsZero() || !set.Complete || !set.FreshUntil.Equal(stamp.Add(dnsmasqPFSnapshotLifetime)) {
			t.Fatalf("native expiry semantics differ: %#v", set)
		}
	}
	for _, raw := range []string{"192.0.2.0/24", "!192.0.2.42", "192.0.2.42\n192.0.2.42", "ff02::1", "::ffff:192.0.2.7"} {
		if _, err := decodeDnsmasqPFTable(raw, plan, alias, 3, stamp); !errors.Is(err, ErrDnsmasqPF) {
			t.Fatalf("non-host or unexpected PF membership accepted: %q, %v", raw, err)
		}
	}
}

func TestDnsmasqPFActivationRequiresDetachedAlias(t *testing.T) {
	group := testDnsmasqPFGroup(t, "global", []domain.DNSDomainPattern{dnsSuffix("example.test")}, nil)
	plan, err := CompileDnsmasqPFPlan(testDnsmasqPFBinding(), []domain.DNSDomainGroup{group})
	if err != nil {
		t.Fatal(err)
	}
	alias := plan.Aliases()[0]
	cron := fmt.Sprintf("0,15,30,45\t*\t*\t*\t*\t(/sbin/pfctl -qt '%s' -T expire '3600') > /dev/null\n", alias.Name)
	if !hasDnsmasqPFIdleCron([]byte(cron), alias) ||
		hasDnsmasqPFIdleCron([]byte(strings.Replace(cron, "3600", "3601", 1)), alias) ||
		hasDnsmasqPFIdleCron([]byte(strings.Replace(cron, "0,15,30,45", "0", 1)), alias) {
		t.Fatal("installed alias expiry syntax was not checked exactly")
	}
	native := "-pa----\t" + alias.Name + "\n\tAddresses:   0\n\tReferences: [ Anchors: 0 Rules: 0 ]\n"
	if !dnsmasqPFAliasesDetached(plan, native, true) {
		t.Fatal("vacant detached alias rejected")
	}
	populated := strings.Replace(native, "Addresses:   0", "Addresses:   2", 1)
	if dnsmasqPFAliasesDetached(plan, populated, true) || !dnsmasqPFAliasesDetached(plan, populated, false) {
		t.Fatal("stale membership is permitted only when withdrawing")
	}
	for _, invalid := range []string{strings.Replace(native, "Rules: 0", "Rules: 1", 1), strings.Replace(native, "Anchors: 0", "Anchors: 1", 1),
		strings.Replace(native, "\tReferences:", "-pa----\tforeign\n\tReferences:", 1)} {
		if dnsmasqPFAliasesDetached(plan, invalid, false) {
			t.Errorf("referenced or unproven alias accepted: %q", invalid)
		}
	}
}
