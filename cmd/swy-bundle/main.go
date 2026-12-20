// Command swy-bundle works on the read-only export bundles of icsm-1566.
//
//	swy-bundle redact -in raw.tar.gz -out redacted.tar.gz -map-out mapping.json [-map-in old.json] [-term name]...
//	swy-bundle shadow -bundle raw-or-redacted.tar.gz -config shadow.json
//	swy-bundle migrate [-topology auto|two-node|four-node] [-wrtdorm FILE] [-opnsense FILE] [-lxc110 FILE] [-ct120 FILE] [-out-dir DIR]
//
// redact masks public addresses, MAC addresses, WireGuard keys, secret-looking
// values, URL credentials and operator-named terms with stable placeholders. The
// mapping file keeps the originals and must stay on the local machine; the
// command refuses to write it inside a git work tree.
//
// shadow replays the node's egress decision from the bundle and compares it
// with the candidate in the config, the same comparison node-egress-shadow
// makes against a live node. It never touches the network.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"switchyard/internal/takeoverbundle"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "swy-bundle:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: swy-bundle redact|shadow|migrate ...")
	}
	switch args[0] {
	case "redact":
		return runRedact(args[1:], stdout)
	case "shadow":
		return runShadow(args[1:], stdout)
	case "migrate":
		return runMigrate(args[1:], stdout)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

type termList []string

func (t *termList) String() string     { return strings.Join(*t, ",") }
func (t *termList) Set(v string) error { *t = append(*t, v); return nil }

func runRedact(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("redact", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	in := flags.String("in", "", "raw export bundle")
	out := flags.String("out", "", "redacted bundle to write")
	mapOut := flags.String("map-out", "", "local-only mapping file to write (must be outside any git work tree)")
	mapIn := flags.String("map-in", "", "mapping from an earlier run, to keep placeholders stable")
	var terms termList
	flags.Var(&terms, "term", "literal domain or host name to mask (repeatable)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *in == "" || *out == "" || *mapOut == "" {
		return errors.New("usage: swy-bundle redact -in FILE -out FILE -map-out FILE [-map-in FILE] [-term NAME]...")
	}
	if inRepo(*mapOut) {
		return fmt.Errorf("refusing to write the mapping %s inside a git work tree; it holds the original values", *mapOut)
	}
	raw, err := os.Open(*in)
	if err != nil {
		return err
	}
	defer raw.Close()
	bundle, err := takeoverbundle.Read(raw)
	if err != nil {
		return err
	}
	mapping, err := loadOrNewMapping(*mapIn)
	if err != nil {
		return err
	}
	redactor := &takeoverbundle.Redactor{Map: mapping, Terms: terms}
	redacted, report, err := redactor.Redact(bundle)
	if err != nil {
		return err
	}
	encoded, err := mapping.Encode()
	if err != nil {
		return err
	}
	if err := writeFile(*mapOut, encoded); err != nil {
		return err
	}
	file, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := redacted.Write(file); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "redacted %d files, dropped %d, replaced %v\n", len(redacted.Files), len(report.DroppedFiles), report.Replaced)
	for _, name := range report.DroppedFiles {
		fmt.Fprintf(stdout, "dropped %s\n", name)
	}
	return nil
}

func loadOrNewMapping(path string) (*takeoverbundle.Mapping, error) {
	if path == "" {
		return takeoverbundle.NewMapping()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return takeoverbundle.LoadMapping(data)
}

func writeFile(path string, content []byte) error {
	return os.WriteFile(path, content, 0o600)
}

// inRepo reports whether the path's directory sits inside a git work tree. A
// worktree or submodule has a .git file instead of a directory; either counts.
func inRepo(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return true
	}
	dir := filepath.Dir(abs)
	// Resolve symlinks of the existing part so a link into a repository is seen.
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}
