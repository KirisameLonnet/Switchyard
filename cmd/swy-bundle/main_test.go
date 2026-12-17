package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow/offline"
	"switchyard/internal/takeoverbundle"
)

func writeBundle(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	b := &takeoverbundle.Bundle{Base: "swy-export-wrtdorm-box-20261217T000000Z", ModTime: time.Unix(1, 0), Files: map[string][]byte{}}
	for name, content := range files {
		b.Files[name] = []byte(content)
	}
	path := filepath.Join(dir, "raw.tar.gz")
	var buf bytes.Buffer
	if err := b.Write(&buf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRedactCommandWritesPrivateMappingOutsideRepo(t *testing.T) {
	dir := t.TempDir()
	raw := writeBundle(t, dir, map[string]string{"MANIFEST.txt": "role=wrtdorm\n", "ip/addr4.txt": "inet 8.8.4.4/24\n"})
	out, mapPath := filepath.Join(dir, "red.tar.gz"), filepath.Join(dir, "map.json")
	var stdout bytes.Buffer
	if err := run([]string{"redact", "-in", raw, "-out", out, "-map-out", mapPath}, &stdout, &stdout); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(mapPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mapping %v %v", info, err)
	}
	f, _ := os.Open(out)
	defer f.Close()
	b, err := takeoverbundle.Read(f)
	if err != nil || strings.Contains(string(b.Files["ip/addr4.txt"]), "8.8.4.4") {
		t.Fatalf("not redacted: %v %s", err, b.Files["ip/addr4.txt"])
	}
	// A mapping inside a git work tree is refused before anything is written.
	repo := filepath.Join(dir, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = run([]string{"redact", "-in", raw, "-out", filepath.Join(dir, "o2"), "-map-out", filepath.Join(repo, "map.json")}, &stdout, &stdout)
	if err == nil || !strings.Contains(err.Error(), "git work tree") {
		t.Fatalf("expected refusal, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, "map.json")); err == nil {
		t.Fatal("mapping was written into the repository")
	}
}

func baseConfig(candidate string) shadowConfig {
	return shadowConfig{Scope: domain.NodeRecoveryScope{TenantID: "t", NodeID: "n", NamespaceID: "ns"},
		Authority: "a", Epoch: "e", Generation: 1,
		Classes: []shadowClass{{Device: "br-lan", Kind: domain.ShadowClassDefault, Name: "default",
			Source: "10.0.0.9", Destination: "93.184.216.34", Candidate: candidate}}}
}

func TestShadowCompareAgainstBundle(t *testing.T) {
	b := &takeoverbundle.Bundle{Base: "b", Files: map[string][]byte{"MANIFEST.txt": []byte("role=wrtdorm\n"),
		"ip/rule4.txt":      []byte("0: from all lookup local\n32766: from all lookup main\n"),
		"ip/route4-all.txt": []byte("default via 10.9.9.9 dev tun2 metric 5\n"),
		"nft/ruleset.json":  []byte(`{"nftables":[]}`)}}
	snapshot, snapshotErr := offline.FromBundle(b)
	now := time.Unix(100, 0)
	match, err := compareBundle(baseConfig("tun2"), snapshot, snapshotErr, now)
	if err != nil || len(match.Divergences) != 0 || len(match.Matches) != 1 {
		t.Fatalf("matching candidate: %+v %v", match, err)
	}
	move, err := compareBundle(baseConfig("tun1"), snapshot, snapshotErr, now)
	if err != nil || len(move.Divergences) != 1 || move.Divergences[0].Kind != domain.ShadowDivergenceMove {
		t.Fatalf("different candidate must diverge: %+v %v", move, err)
	}
	// An OPNsense bundle cannot be replayed: every class is unknown, never a match.
	pf := &takeoverbundle.Bundle{Base: "b", Files: map[string][]byte{"MANIFEST.txt": []byte("role=opnsense\n")}}
	s, serr := offline.FromBundle(pf)
	unknown, err := compareBundle(baseConfig("tun2"), s, serr, now)
	if err != nil || len(unknown.Divergences) != 1 || unknown.Divergences[0].Kind != domain.ShadowDivergenceUnknown || len(unknown.Matches) != 0 {
		t.Fatalf("unreplayable bundle must report unknown: %+v %v", unknown, err)
	}
	// An OPNsense bundle with PF evidence is replayed.
	pfb := &takeoverbundle.Bundle{Base: "b", Files: map[string][]byte{"MANIFEST.txt": []byte("role=opnsense\n"),
		"pf/rules.txt":           []byte("pass in quick on br-lan route-to (wg0 10.9.9.1) inet all keep state\n"),
		"net/netstat-route4.txt": []byte("Internet:\ndefault 10.8.8.1 UGS vtnet0\n"),
		"net/ifconfig.txt":       []byte("br-lan: flags=1\n")}}
	ps, perr := offline.FromBundle(pfb)
	pfMatch, err := compareBundle(baseConfig("wg0"), ps, perr, now)
	if err != nil || len(pfMatch.Divergences) != 0 || len(pfMatch.Matches) != 1 {
		t.Fatalf("PF bundle match: %+v %v", pfMatch, err)
	}
	pfMove, err := compareBundle(baseConfig("vtnet0"), ps, perr, now)
	if err != nil || len(pfMove.Divergences) != 1 || pfMove.Divergences[0].Kind != domain.ShadowDivergenceMove {
		t.Fatalf("PF bundle move: %+v %v", pfMove, err)
	}
	bad := baseConfig("tun2")
	bad.Classes = nil
	if _, err := compareBundle(bad, snapshot, snapshotErr, now); err == nil {
		t.Fatal("empty classes accepted")
	}
}
