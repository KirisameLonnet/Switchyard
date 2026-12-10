//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

func jsonDecode(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	return dec.Decode(v)
}

// dialIdentity connects to an exit backend's echo port from inside the given
// namespace and returns the greeting, proving which backend carried the flow.
func dialIdentity(ns, target string) (string, error) {
	cmd := exec.Command("ip", "netns", "exec", ns, "nc", "-w", "2", target)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return "", fmt.Errorf("nc %s in %s: %w: %s", target, ns, err, text)
	}
	if text == "" {
		return "", fmt.Errorf("nc %s in %s returned nothing", target, ns)
	}
	lines := strings.Split(text, "\n")
	return strings.TrimSpace(lines[0]), nil
}

// digIn runs a real dig query inside a namespace and returns the A answer and
// response status.
func digIn(ns, server, name string) (answer string, status string, err error) {
	cmd := exec.Command("ip", "netns", "exec", ns, "dig", "+time=2", "+tries=1",
		"+noall", "+answer", "+comments", "@"+server, name, "A")
	out, err := cmd.CombinedOutput()
	text := string(out)
	if err != nil {
		return "", "", fmt.Errorf("dig in %s: %w: %s", ns, err, strings.TrimSpace(text))
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "status:") {
			if i := strings.Index(line, "status:"); i >= 0 {
				status = strings.TrimSpace(strings.SplitN(line[i+len("status:"):], ",", 2)[0])
			}
		}
	}
	fields := strings.Fields(text)
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 5 && f[3] == "A" {
			answer = f[4]
		}
	}
	_ = fields
	return answer, status, nil
}

func runIn(ns string, args ...string) (string, error) {
	full := append([]string{"netns", "exec", ns}, args...)
	out, err := exec.Command("ip", full...).CombinedOutput()
	return string(out), err
}
