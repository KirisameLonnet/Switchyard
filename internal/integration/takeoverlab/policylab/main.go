// policylab drives the large-prefix-list verification on the replica nodes: it
// compiles synthetic rule-source lists with the production compiler, installs
// and replaces them through the production platform adapters, counts what the
// kernel holds, and probes the data path for leaks while replacements run.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

const usage = `usage: policylab <command> [--flag value ...]

node commands (run on the node itself; flags: --profile openwrt|linux --chn N ...)
  setup  routes-up  install [--version a|b]  replace --to a|b
  replace-loop --count N [--pause-ms M]  report  routes-down  clear
data path
  probe [--port 8443] [--duration 60s] [--workers 6] [--interval-ms 3]
  opnsense-render --version a|b --out FILE   PF text from the production OPNsense compiler
  targets              print the probe destinations and expected exits as JSON
  lists [--version a]  print the list names and prefix counts
`

func flags(args []string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(args); i++ {
		if key, ok := strings.CutPrefix(args[i], "--"); ok {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				out[key] = args[i+1]
				i++
			} else {
				out[key] = "true"
			}
		}
	}
	return out
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "policylab:", err)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	f := flags(os.Args[2:])
	switch os.Args[1] {
	case "probe":
		duration, err := time.ParseDuration(defaultFlag(f, "duration", "60s"))
		if err != nil {
			fail(err)
		}
		workers := 6
		fmt.Sscanf(defaultFlag(f, "workers", "6"), "%d", &workers)
		interval := 3
		fmt.Sscanf(defaultFlag(f, "interval-ms", "3"), "%d", &interval)
		targets := probeTargets()
		if f["profile"] == "opnsense" {
			targets = opnsenseTargets()
		}
		if err := probe(defaultFlag(f, "port", "8443"), duration, workers, time.Duration(interval)*time.Millisecond, time.Second, targets, os.Stdout); err != nil {
			fail(err)
		}
	case "send":
		if err := sendFile(f["listen"], f["file"]); err != nil {
			fail(err)
		}
	case "opnsense-render":
		if err := opnsenseRender(f); err != nil {
			fail(err)
		}
	case "targets":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(probeTargets())
	case "lists":
		sizes, err := parseSizes(f)
		if err != nil {
			fail(err)
		}
		lists, err := buildLists(defaultFlag(f, "version", "a"), sizes)
		if err != nil {
			fail(err)
		}
		total := 0
		for _, l := range lists {
			fmt.Printf("%-10s %6d prefixes -> %s\n", l.Name, len(l.Prefixes), l.Exit)
			total += len(l.Prefixes)
		}
		fmt.Printf("%-10s %6d\n", "total", total)
	default:
		if handled, err := runDomainCommand(os.Args[1], f); handled {
			if err != nil {
				fail(err)
			}
			return
		}
		if err := runNodeCommand(os.Args[1], f); err != nil {
			fail(err)
		}
	}
}

func defaultFlag(f map[string]string, key, fallback string) string {
	if v, ok := f[key]; ok {
		return v
	}
	return fallback
}
