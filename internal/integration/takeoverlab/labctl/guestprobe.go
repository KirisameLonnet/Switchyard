//go:build linux

package main

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// A node provided by a QEMU guest has no namespace, so probes that start from
// it run on the guest console with the firmware's own tools.

func guestFor(t *Topology, node string) *Guest {
	n := t.NodeByName(node)
	if n == nil || n.Guest == "" {
		return nil
	}
	for i := range t.Guests {
		if t.Guests[i].Name == n.Guest {
			return &t.Guests[i]
		}
	}
	return nil
}

// guestShell runs a POSIX script on a guest. The OPNsense console shell is csh,
// which rejects "2>" and "$(...)", so the script is handed to sh there.
func guestShell(t *Topology, g Guest, script string, timeout time.Duration) (string, error) {
	st := guestStateFor(t, g.Name)
	if st == nil {
		return "", fmt.Errorf("guest %s is not running", g.Name)
	}
	if g.Product == "opnsense" {
		script = "echo " + base64.StdEncoding.EncodeToString([]byte(script)) + " | b64decode -r | sh"
		out, err := guestRunScript(g, st, script, timeout)
		return cleanConsole(out), err
	}
	return guestRunScript(g, st, script, timeout)
}

func guestPing(t *Topology, g Guest, target string, count int) (bool, string) {
	flags := "-W 2"
	if g.Product == "opnsense" {
		flags = "-t 8"
	}
	for range 3 {
		out, err := guestShell(t, g, fmt.Sprintf("ping -c %d %s %s", count, flags, target), 60*time.Second)
		if err == nil && regexp.MustCompile(fmt.Sprintf(`%d (packets )?received`, count)).MatchString(out) {
			return true, out
		}
		_ = out
	}
	return false, "no replies"
}

var idPattern = regexp.MustCompile(`(?m)^ID=([A-Za-z0-9_.-]+)\s*$`)

// dialFrom connects to host:port from a node, in its namespace or on its guest
// console, and returns the one-line identity the echo service prints.
func dialFrom(t *Topology, node, target string) (string, error) {
	g := guestFor(t, node)
	if g == nil {
		return dialIdentity(nsName(t, node), target)
	}
	host, port, _ := strings.Cut(target, ":")
	out, err := guestShell(t, *g, fmt.Sprintf("echo ID=$(swy-helper serve dial --target %s:%s 2>&1 | head -n1)", host, port), 30*time.Second)
	if err != nil {
		return "", err
	}
	m := idPattern.FindStringSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("nc %s from guest %s returned nothing: %s", target, g.Name, serialTail(out))
	}
	return m[1], nil
}

var base64Fragment = regexp.MustCompile(`^[A-Za-z0-9+/=\s\x08]{16,}$`)

// cleanConsole drops the folded echo of the encoded command line and the shell
// prompt, leaving only what the decoded script printed. Without it the encoded
// text, which contains digits, could satisfy a check by accident.
func cleanConsole(out string) string {
	var kept []string
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if strings.Contains(line, "b64decode") || strings.Contains(line, "root@") ||
			strings.Contains(line, "\x08") || strings.HasPrefix(strings.TrimSpace(line), "echo ") ||
			base64Fragment.MatchString(line) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}
