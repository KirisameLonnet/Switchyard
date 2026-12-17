package takeoverbundle

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The export scripts must stay read-only. This test reads the assembled scripts
// and checks the two things a reviewer would check by eye: the command
// whitelist holds no write verb, and every command the script body runs through
// ro, rogrep, rocount or sd is in that whitelist.

var writeWords = map[string]bool{"add": true, "del": true, "delete": true, "flush": true, "restart": true,
	"reload": true, "start": true, "stop": true, "enable": true, "disable": true, "commit": true, "apply": true,
	"replace": true, "change": true, "set": true, "save": true, "load": true, "kill": true, "reset": true,
	"-w": true, "-F": true, "-x": true}

func exportScripts(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("../../deploy/takeover-prep/export/swy-export-*.sh")
	if err != nil || len(paths) != 4 {
		t.Fatalf("expected the four export scripts, got %v (%v)", paths, err)
	}
	return paths
}

func whitelist(t *testing.T, script string) map[string]bool {
	t.Helper()
	m := regexp.MustCompile(`(?s)\nWHITELIST='([^']*)'`).FindStringSubmatch(script)
	if m == nil {
		t.Fatal("no WHITELIST block")
	}
	list := map[string]bool{}
	for _, line := range strings.Split(m[1], "\n") {
		if line != "" {
			list[line] = true
		}
	}
	return list
}

func TestExportWhitelistsHoldNoWriteVerb(t *testing.T) {
	for _, path := range exportScripts(t) {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for line := range whitelist(t, string(content)) {
			fields := strings.Fields(line)
			for i, word := range fields {
				if i > 0 && writeWords[word] {
					t.Errorf("%s: whitelist entry %q contains %q", filepath.Base(path), line, word)
				}
				if i > 0 && (word == "-e" || word == "-r") && fields[0] == "crontab" {
					t.Errorf("%s: %q edits the crontab", filepath.Base(path), line)
				}
				if i > 0 && word == "-f" && (fields[0] == "nft" || fields[0] == "pfctl" || fields[0] == "unbound-control") {
					t.Errorf("%s: %q loads a file", filepath.Base(path), line)
				}
			}
		}
	}
}

func TestExportBodiesRunOnlyWhitelistedCommands(t *testing.T) {
	invocation := regexp.MustCompile(`^\s*(ro|rogrep|rocount|sd)\s+(.*)$`)
	for _, path := range exportScripts(t) {
		content, _ := os.ReadFile(path)
		script := string(content)
		list := whitelist(t, script)
		body := script[strings.Index(script, "\nbegin\n"):]
		start := script[:strings.Index(script, "\nbegin\n")]
		count := 0
		for _, line := range strings.Split(start[strings.Index(start, "state_cmds() {"):]+"\n"+body, "\n") {
			m := invocation.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			rest := strings.Fields(m[2])
			switch m[1] {
			case "ro":
				if rest[0] == "-raw" {
					rest = rest[1:]
				}
				rest = rest[1:] // output name
			case "rocount":
				rest = rest[1:]
			case "rogrep":
				// name 'pattern with spaces' command...
				rest = rest[1:]
				joined := strings.Join(rest, " ")
				end := strings.Index(joined[1:], "'")
				rest = strings.Fields(joined[end+2:])
			}
			command := strings.Join(rest, " ")
			if !list[command] {
				t.Errorf("%s: %q (%s) is not in the whitelist", filepath.Base(path), command, line)
			}
			count++
		}
		if count < 10 {
			t.Errorf("%s: only %d invocations parsed", filepath.Base(path), count)
		}
	}
}

func TestExportScriptsKeepSecretGuards(t *testing.T) {
	for _, path := range exportScripts(t) {
		content, _ := os.ReadFile(path)
		script := string(content)
		for _, needle := range []string{"DENY_GLOBS=", "*private*", "*/sing-box/config.json", "<REDACTED>", "state-unchanged", "umask 077"} {
			if !strings.Contains(script, needle) {
				t.Errorf("%s: missing %q", filepath.Base(path), needle)
			}
		}
		// No script may ask for a secret-bearing wg dump or the OPNsense config.
		for _, forbidden := range []string{"wg show all dump", "wg showconf", "cat /conf/config.xml"} {
			if strings.Contains(script, forbidden) {
				t.Errorf("%s: contains %q", filepath.Base(path), forbidden)
			}
		}
	}
}
