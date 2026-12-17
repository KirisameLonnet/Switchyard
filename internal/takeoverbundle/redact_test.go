package takeoverbundle

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func sampleBundle() *Bundle {
	return &Bundle{Base: "swy-export-wrtdorm-homebox-20261217T040248Z", ModTime: time.Unix(1, 0).UTC(), Files: map[string][]byte{
		"MANIFEST.txt":  []byte("role=wrtdorm started=x\nrc=0 sys/uname.txt <= uname -a\n"),
		"sys/uname.txt": []byte("Linux homebox 6.6 x86_64\n"),
		"ip/addr4.txt": []byte("inet 82.139.215.229/24 brd 82.139.215.255 scope global pppoe-wan\n" +
			"inet 192.168.1.1/24 scope global br-lan\ninet 100.64.1.2/32 scope global x\n" +
			"default via 82.139.215.1 dev pppoe-wan\n82.139.215.0/24 dev pppoe-wan scope link\n" +
			"1.0.1.0/24 via 10.0.0.2 dev tun1\n8.8.8.8 via 10.0.0.2 dev tun1\n"),
		"ip/addr6.txt": []byte("inet6 2409:8a00:1:2::5/64 scope global\ninet6 fe80::1/64 scope link\ninet6 fd00::5/64\n" +
			"2409:8a00:1::/48 dev x\naa:bb:cc:dd:ee:ff 2001:db8::7\n"),
		"wg/show-all.txt": []byte("peer: " + strings.Repeat("A", 43) + "=\n  endpoint: 203.0.113.9:51820\n  endpoint: 93.184.216.34:51820\n" +
			"link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n"),
		"uci/network.txt": []byte("network.wg0.private_key='<REDACTED>'\nnetwork.wg0.psk='AbCdEf=='\n" +
			"{\"password\": \"hunter2\", \"user\": \"a\"}\nserver https://bob:pw@sub.example.org/x?token=abc123&u=1\n" +
			"bird password \"s3cret\";\nversion build 1.2.3\n"),
		"dns/note.txt":        []byte("forward to pub.corp.example and host.pub.corp.example, homebox here\n"),
		"ctl/private.key":     []byte("PRIVATE"),
		"ctl/hash/config.xml": []byte("x"),
	}}
}

func TestRedactMasksAndKeepsStructure(t *testing.T) {
	mapping, err := NewMapping()
	if err != nil {
		t.Fatal(err)
	}
	redactor := &Redactor{Map: mapping, Terms: []string{"corp.example"}}
	out, report, err := redactor.Redact(sampleBundle())
	if err != nil {
		t.Fatal(err)
	}
	if out.Base != "swy-export-wrtdorm-redacted-20261217T040248Z" {
		t.Fatalf("base %q", out.Base)
	}
	if len(report.DroppedFiles) != 2 {
		t.Fatalf("dropped %v", report.DroppedFiles)
	}
	all := ""
	for name, content := range out.Files {
		all += "== " + name + "\n" + string(content)
	}
	for _, leaked := range []string{"82.139.215.229", "82.139.215.1", "93.184.216.34", "2409:8a00:1:2::5", "aa:bb:cc:dd:ee:ff",
		"52:54:00:12:34:56", strings.Repeat("A", 43), "hunter2", "bob:pw", "abc123", "s3cret", "AbCdEf", "homebox", "corp.example"} {
		if strings.Contains(all, leaked) {
			t.Errorf("leaked %q in\n%s", leaked, all)
		}
	}
	for _, kept := range []string{"192.168.1.1/24", "100.64.1.2/32", "82.139.215.0/24", "1.0.1.0/24", "10.0.0.2", "203.0.113.9:51820",
		"fe80::1/64", "fd00::5/64", "2409:8a00:1::/48", "2001:db8::7", "ff:ff:ff:ff:ff:ff", "private_key='<REDACTED>'"} {
		if !strings.Contains(all, kept) {
			t.Errorf("lost %q in\n%s", kept, all)
		}
	}
	if !strings.Contains(all, "198.18.0.1/24") {
		t.Errorf("host address with prefix length should map to placeholder keeping /24:\n%s", all)
	}
	if got := string(out.Files["ip/addr4.txt"]); strings.Count(got, "198.18.0.") < 2 {
		t.Errorf("same address must map to the same placeholder:\n%s", got)
	}
	if _, ok := out.Files["ctl/private.key"]; ok {
		t.Error("denied file survived")
	}
	// The mapping keeps originals of addresses but nothing of secrets.
	encoded, _ := mapping.Encode()
	for _, secret := range []string{"hunter2", "s3cret", "AbCdEf", "abc123", "pw"} {
		if bytes.Contains(encoded, []byte(secret)) && secret != "pw" {
			t.Errorf("mapping holds secret %q", secret)
		}
	}
	if mapping.IPv4["82.139.215.229"] == "" {
		t.Error("mapping lost the original address")
	}
}

func TestRedactIsStableAcrossRunsAndInstances(t *testing.T) {
	mapping, _ := NewMapping()
	first, _, _ := (&Redactor{Map: mapping}).Redact(sampleBundle())
	encoded, _ := mapping.Encode()
	loaded, err := LoadMapping(encoded)
	if err != nil {
		t.Fatal(err)
	}
	second, _, _ := (&Redactor{Map: loaded}).Redact(sampleBundle())
	for name, content := range first.Files {
		if !bytes.Equal(content, second.Files[name]) {
			t.Fatalf("%s differs between runs:\n%s\n--\n%s", name, content, second.Files[name])
		}
	}
	// A new address in a later bundle gets the next placeholder, not a reused one.
	later := &Bundle{Base: "swy-export-wrtdorm-homebox-20261218T000000Z", Files: map[string][]byte{
		"MANIFEST.txt": []byte("role=wrtdorm\n"), "x.txt": []byte("8.8.8.8 and 9.9.9.9\n")}}
	out, _, _ := (&Redactor{Map: loaded}).Redact(later)
	if got := string(out.Files["x.txt"]); !strings.Contains(got, loaded.IPv4["9.9.9.9"]) || loaded.IPv4["8.8.8.8"] == loaded.IPv4["9.9.9.9"] {
		t.Fatalf("placeholders not distinct/stable: %s %v", got, loaded.IPv4)
	}
}

func TestBundleRoundTripAndRejection(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleBundle().Write(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Role() != "wrtdorm" || string(got.Files["sys/uname.txt"]) != "Linux homebox 6.6 x86_64\n" {
		t.Fatalf("round trip lost data: %v", got.Role())
	}
	var again bytes.Buffer
	if err := got.Write(&again); err != nil || !bytes.Equal(buf.Bytes(), again.Bytes()) {
		t.Fatal("encoding is not deterministic")
	}
	if _, err := Read(strings.NewReader("not gzip")); err == nil {
		t.Fatal("garbage accepted")
	}
	bad := &Bundle{Base: "a/b", Files: map[string][]byte{"x": nil}}
	if bad.Write(&bytes.Buffer{}) == nil {
		t.Fatal("nested base accepted")
	}
}
