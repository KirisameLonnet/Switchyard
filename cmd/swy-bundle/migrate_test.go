package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/takeoverbundle"
)

func writeNamedBundle(t *testing.T, dir, filename, base string, files map[string]string) string {
	t.Helper()
	b := &takeoverbundle.Bundle{Base: base, ModTime: time.Unix(100, 0).UTC(), Files: map[string][]byte{}}
	for k, v := range files {
		b.Files[k] = []byte(v)
	}
	var buf bytes.Buffer
	if err := b.Write(&buf); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, filename)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func wrtFiles(withDownstreamRoute bool) map[string]string {
	ds := ""
	if withDownstreamRoute {
		ds = "192.168.10.0/24 via 192.168.1.10 dev br-lan proto static\n"
	}
	return map[string]string{
		"MANIFEST.txt": "role=wrtdorm state-unchanged=yes\n",
		"ip/addr4.txt": "2: br-lan: <BROADCAST,MULTICAST,UP>\n" +
			"    inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan\n" +
			"3: wg0: <POINTOPOINT,NOARP,UP>\n" +
			"    inet 10.0.0.1/24 scope global wg0\n",
		"ip/rule4.txt": "0:\tfrom all lookup local\n" +
			"90:\tfrom 192.168.1.42 lookup 201\n" +
			"96:\tfrom all lookup 204\n" +
			"32766:\tfrom all lookup main\n",
		"ip/route4-all.txt": "default via 198.18.0.1 dev tun1 proto bird metric 32\n" +
			"192.168.1.0/24 dev br-lan proto kernel scope link src 192.168.1.1\n" +
			"10.0.0.0/24 dev wg0 proto kernel scope link src 10.0.0.1\n" +
			ds +
			"1.0.1.0/24 via 198.18.0.5 dev pppoe-wan proto bird metric 32\n" +
			"default dev tun2 table 201 scope link\n" +
			"198.51.100.0/24 dev tun4 table 204 scope link\n",
		"nft/ruleset.json": `{"nftables":[]}`,
	}
}

func opnTwoNodeFiles(pfRules string) map[string]string {
	return map[string]string{
		"MANIFEST.txt":      "role=opnsense state-unchanged=yes\n",
		"wg/interfaces.txt": "",
		"pf/nat.txt":        "no nat on vtnet0 inet from 192.168.10.0/24 to any\n",
		"pf/rules.txt":      pfRules,
		"net/netstat-route4.txt": "Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n" +
			"default 192.168.1.1 UGS vtnet0\n192.168.10.0/24 link#2 U vtnet1\n",
		"net/ifconfig.txt": "vtnet0: flags=8843 mtu 1500\n\tinet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255\n" +
			"vtnet1: flags=8843 mtu 1500\n\tinet 192.168.10.1 netmask 0xffffff00 broadcast 192.168.10.255\n",
	}
}

func verifyIntentFile(t *testing.T, path, tenant string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	_, err = compiler.AnalyzeIntentSnapshot(tenant, domain.Snapshot{
		Kind:    domain.SnapshotIntent,
		Version: "cmd-test-v1",
		Digest:  hex.EncodeToString(sum[:]),
		Content: data,
	})
	if err != nil {
		t.Fatalf("AnalyzeIntentSnapshot failed on %s: %v\n%s", path, err, string(data))
	}
}

func TestMigrateCommandTwoNodeAllConsistentAndDetectsDivergence(t *testing.T) {
	dir := t.TempDir()
	wrtOK := writeNamedBundle(t, dir, "wrt-ok.tar.gz", "swy-export-wrtdorm-redacted-20261220T000000Z", wrtFiles(true))
	opnOK := writeNamedBundle(t, dir, "opn-ok.tar.gz", "swy-export-opnsense-redacted-20261220T000000Z",
		opnTwoNodeFiles("pass in quick on vtnet1 inet from 192.168.10.0/24 to any keep state\n"))
	outOK := filepath.Join(dir, "out-ok")

	var stdout bytes.Buffer
	if err := run([]string{"migrate", "-tenant", "lonnet", "-wrtdorm", wrtOK, "-opnsense", opnOK, "-out-dir", outOK}, &stdout, &stdout); err != nil {
		t.Fatalf("migrate failed: %v", err)
	}
	verifyIntentFile(t, filepath.Join(outOK, "intent.json"), "lonnet")
	for _, f := range []string{"intent.json", "topology.json", "shadow-wrtdorm.json", "shadow-opnsense.json", "shadow-report-wrtdorm.json", "shadow-report-opnsense.json", "migration-report.json"} {
		info, err := os.Stat(filepath.Join(outOK, f))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected %s with mode 0600, got %v err=%v", f, info, err)
		}
	}
	var sum MigrationSummary
	rawSum, err := os.ReadFile(filepath.Join(outOK, "migration-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawSum, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Topology != takeoverbundle.TopologyTwoNode || sum.Divergent != 0 || sum.Unknown != 0 || sum.Consistent == 0 {
		t.Fatalf("expected all consistent two-node summary, got %+v\nstdout:\n%s", sum, stdout.String())
	}

	// Missing downstream route on wrtdorm must surface as a move divergence,
	// and an unmodeled PF anchor on opnsense must surface as unknown.
	wrtMiss := writeNamedBundle(t, dir, "wrt-miss.tar.gz", "swy-export-wrtdorm-redacted-20261220T000000Z", wrtFiles(false))
	opnUnk := writeNamedBundle(t, dir, "opn-unk.tar.gz", "swy-export-opnsense-redacted-20261220T000000Z",
		opnTwoNodeFiles("anchor \"unmodeled\" all\npass in quick on vtnet1 inet from any to any keep state\n"))
	outDiv := filepath.Join(dir, "out-div")
	stdout.Reset()
	if err := run([]string{"migrate", "-tenant", "lonnet", "-wrtdorm", wrtMiss, "-opnsense", opnUnk, "-out-dir", outDiv}, &stdout, &stdout); err != nil {
		t.Fatalf("migrate divergence run failed: %v", err)
	}
	rawDiv, _ := os.ReadFile(filepath.Join(outDiv, "migration-report.json"))
	var sumDiv MigrationSummary
	if err := json.Unmarshal(rawDiv, &sumDiv); err != nil {
		t.Fatal(err)
	}
	if sumDiv.Divergent != 1 || sumDiv.Unknown != 1 {
		t.Fatalf("expected 1 divergent (missing 192.168.10.0/24 return) and 1 unknown (anchor), got %+v", sumDiv)
	}
}

func TestMigrateCommandFourNodeEndToEnd(t *testing.T) {
	dir := t.TempDir()
	wrt := writeNamedBundle(t, dir, "wrt.tar.gz", "swy-export-wrtdorm-redacted-20261220T000000Z", wrtFiles(false))
	opn := writeNamedBundle(t, dir, "opn.tar.gz", "swy-export-opnsense-redacted-20261220T000000Z", map[string]string{
		"MANIFEST.txt":      "role=opnsense state-unchanged=yes\n",
		"wg/interfaces.txt": "wg_dorm\n",
		"pf/nat.txt":        "nat on vtnet0 inet from 10.30.0.0/24 to any -> (vtnet0)\n",
		"pf/rules.txt": "pass in quick on vtnet1 route-to (wg_dorm 10.20.0.1) inet from (vtnet1:network) to <whitelist> flags S/SA keep state\n" +
			"pass in quick on vtnet1 route-to (vtnet1 10.30.0.110) inet from (vtnet1:network) to any flags S/SA keep state\n",
		"pf/tables/whitelist.txt": "count=1\n198.51.100.0/24\n",
		"net/netstat-route4.txt":  "Internet:\ndefault 192.0.2.1 UGS vtnet0\n10.30.0.0/24 link#2 U vtnet1\n",
		"net/ifconfig.txt": "vtnet0: flags=8843 mtu 1500\n\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\n" +
			"vtnet1: flags=8843 mtu 1500\n\tinet 10.30.0.1 netmask 0xffffff00 broadcast 10.30.0.255\n",
	})
	lxc := writeNamedBundle(t, dir, "lxc.tar.gz", "swy-export-linux-exit-redacted-20261220T000000Z", map[string]string{
		"MANIFEST.txt":      "role=linux-exit state-unchanged=yes\n",
		"ip/addr4.txt":      "2: eth0: <UP>\n    inet 10.30.0.110/24 scope global eth0\n",
		"ip/rule4.txt":      "0: from all lookup local\n32766: from all lookup main\n",
		"ip/route4-all.txt": "default via 198.18.1.1 dev tun0 metric 32\n10.30.0.0/24 dev eth0 proto kernel scope link src 10.30.0.110\n",
		"nft/ruleset.json":  `{"nftables":[]}`,
	})
	ct := writeNamedBundle(t, dir, "ct.tar.gz", "swy-export-ct120-redacted-20261220T000000Z", map[string]string{
		"MANIFEST.txt":      "role=ct120 state-unchanged=yes\n",
		"ip/addr4.txt":      "2: eth0: <UP>\n    inet 10.30.0.120/24 scope global eth0\n3: wg0: <UP>\n    inet 10.40.0.1/24 scope global wg0\n",
		"ip/rule4.txt":      "0: from all lookup local\n32766: from all lookup main\n",
		"ip/route4-all.txt": "default via 10.30.0.1 dev eth0\n10.30.0.0/24 dev eth0 proto kernel scope link src 10.30.0.120\n",
		"nft/ruleset.json":  `{"nftables":[]}`,
	})
	out := filepath.Join(dir, "out-4")
	var stdout bytes.Buffer
	if err := run([]string{"migrate", "-tenant", "lonnet", "-wrtdorm", wrt, "-opnsense", opn, "-lxc110", lxc, "-ct120", ct, "-out-dir", out}, &stdout, &stdout); err != nil {
		t.Fatalf("four-node migrate failed: %v", err)
	}
	verifyIntentFile(t, filepath.Join(out, "intent.json"), "lonnet")
	raw, _ := os.ReadFile(filepath.Join(out, "migration-report.json"))
	var sum MigrationSummary
	if err := json.Unmarshal(raw, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Topology != takeoverbundle.TopologyFourNode || len(sum.Nodes) != 4 || sum.Unknown != 0 {
		t.Fatalf("unexpected four-node summary: %+v", sum)
	}
}

func TestMigrateCommandPartialOPNsenseOnlyReportsWRTDormUnknown(t *testing.T) {
	dir := t.TempDir()
	opn := writeNamedBundle(t, dir, "opn.tar.gz", "swy-export-opnsense-redacted-20261220T000000Z",
		opnTwoNodeFiles("pass in quick on vtnet1 inet from 192.168.10.0/24 to any keep state\n"))
	out := filepath.Join(dir, "out-partial")
	var stdout bytes.Buffer
	if err := run([]string{"migrate", "-tenant", "lonnet", "-opnsense", opn, "-out-dir", out}, &stdout, &stdout); err != nil {
		t.Fatalf("partial migrate failed: %v", err)
	}
	verifyIntentFile(t, filepath.Join(out, "intent.json"), "lonnet")
	raw, _ := os.ReadFile(filepath.Join(out, "migration-report.json"))
	var sum MigrationSummary
	if err := json.Unmarshal(raw, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Topology != takeoverbundle.TopologyTwoNode || sum.Unknown == 0 || sum.Consistent == 0 {
		t.Fatalf("expected opnsense consistent and wrtdorm unknown, got %+v", sum)
	}
	if !strings.Contains(stdout.String(), "bundle not provided for wrtdorm") {
		t.Fatalf("expected missing wrtdorm reason in stdout:\n%s", stdout.String())
	}
}
