package pf

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"time"
)

// Runner runs one read-only native command and returns its standard output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

var tableName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// readOnly is the whole command surface of a shadow run. Anything else is
// refused before it reaches the shell-less exec, whatever the caller passes.
func readOnly(name string, args []string) bool {
	join := func(a ...string) bool {
		if len(a) != len(args) {
			return false
		}
		for i := range a {
			if a[i] != args[i] {
				return false
			}
		}
		return true
	}
	switch name {
	case "pfctl":
		return join("-sr") || (len(args) == 4 && args[0] == "-t" && tableName.MatchString(args[1]) &&
			args[2] == "-T" && args[3] == "show")
	case "netstat":
		return join("-rn", "-f", "inet")
	case "ifconfig":
		return join("-a")
	}
	return false
}

// ExecRunner runs the read-only commands with a fixed environment and a bounded
// output.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	if !readOnly(name, args) {
		return nil, fmt.Errorf("%w: %s %v is not a read-only shadow command", ErrPF, name, args)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/usr/sbin:/bin:/usr/bin"}
	var out bytes.Buffer
	cmd.Stdout = &limitWriter{w: &out, left: 64 << 20}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrPF, name, err)
	}
	return out.Bytes(), nil
}

type limitWriter struct {
	w    *bytes.Buffer
	left int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if len(p) > l.left {
		return 0, fmt.Errorf("%w: command output too large", ErrPF)
	}
	l.left -= len(p)
	return l.w.Write(p)
}

// Collect reads the live evidence once. A table that cannot be read is recorded
// and makes only the rules naming it unprovable; the rules, routes or
// interfaces failing to read fail the whole collection.
func Collect(ctx context.Context, run Runner) (*Snapshot, error) {
	if run == nil {
		return nil, ErrPF
	}
	rulesText, err := run(ctx, "pfctl", "-sr")
	if err != nil {
		return nil, err
	}
	routesText, err := run(ctx, "netstat", "-rn", "-f", "inet")
	if err != nil {
		return nil, err
	}
	ifaceText, err := run(ctx, "ifconfig", "-a")
	if err != nil {
		return nil, err
	}
	snapshot := &Snapshot{Rules: ParseRules(string(rulesText)), Ifaces: ParseInterfaces(string(ifaceText)),
		Tables: map[string]*Table{}, TableErrors: map[string]string{}}
	if snapshot.Routes, err = ParseRoutes(string(routesText)); err != nil {
		return nil, err
	}
	for _, name := range snapshot.TableNames() {
		if !tableName.MatchString(name) {
			snapshot.TableErrors[name] = "table name " + name + " cannot be read safely"
			continue
		}
		text, err := run(ctx, "pfctl", "-t", name, "-T", "show")
		if err != nil {
			snapshot.TableErrors[name] = "table " + name + " could not be read"
			continue
		}
		snapshot.Tables[name] = ParseTable(string(text))
	}
	return snapshot, nil
}

// TableNames lists the tables the rules reference, sorted.
func (s *Snapshot) TableNames() []string {
	seen := map[string]bool{}
	for _, rule := range s.Rules {
		for _, addr := range []Addr{rule.Src, rule.Dst} {
			for _, item := range addr.Items {
				if item.Kind == ItemTable {
					seen[item.Name] = true
				}
			}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
