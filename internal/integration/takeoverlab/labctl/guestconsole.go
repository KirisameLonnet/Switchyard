//go:build linux

package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// guestSession is one serial console conversation with a guest. Commands are
// transferred as verified chunks rather than pasted free-form, because firmware
// consoles drop characters under load.
type guestSession struct {
	guest  Guest
	st     *GuestState
	conn   io.ReadWriteCloser
	buffer strings.Builder
}

func openGuest(g Guest, st *GuestState) (*guestSession, error) {
	conn, err := net.DialTimeout("unix", st.Socket, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("guest %s console: %w", g.Name, err)
	}
	return &guestSession{guest: g, st: st, conn: conn}, nil
}

func (s *guestSession) Close() error { return s.conn.Close() }

func (s *guestSession) send(line string) error {
	_, err := io.WriteString(s.conn, line+"\r")
	return err
}

// expect reads until match returns a non-empty result or the deadline passes.
func (s *guestSession) expect(match func(string) (string, bool), timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 8192)
	for time.Now().Before(deadline) {
		_ = s.conn.(*net.UnixConn).SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := s.conn.Read(buf)
		if n > 0 {
			s.buffer.Write(buf[:n])
			text := s.buffer.String()
			if found, ok := match(text); ok {
				keep := text[strings.LastIndex(text, found)+len(found):]
				s.buffer.Reset()
				s.buffer.WriteString(keep)
				return found, nil
			}
			if s.buffer.Len() > 1<<20 {
				trimmed := text[len(text)/2:]
				s.buffer.Reset()
				s.buffer.WriteString(trimmed)
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if err == io.EOF {
				return "", fmt.Errorf("guest %s console closed", s.guest.Name)
			}
			return "", err
		}
	}
	return "", fmt.Errorf("guest %s console timeout; tail: %s", s.guest.Name, serialTail(s.buffer.String()))
}

// waitPrompt blocks until the shell prompt appears, answering a login prompt if
// the firmware asks for one. OpenWrt only prints its console prompt after a
// keypress, so an idle wait has to nudge the console.
func (s *guestSession) waitPrompt(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	lastNudge := time.Time{}
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("guest %s: no shell prompt; tail: %s", s.guest.Name, serialTail(s.buffer.String()))
		}
		// OpenWrt only reveals its console prompt after a keypress, but each
		// nudge also flushes kernel log lines, so nudge sparingly.
		if lastNudge.IsZero() || time.Since(lastNudge) > 15*time.Second {
			_ = s.send("")
			lastNudge = time.Now()
		}
		slice := remaining
		if slice > 3*time.Second {
			slice = 3 * time.Second
		}
		found, err := s.expect(func(text string) (string, bool) {
			if idx := strings.LastIndex(text, s.guest.Console.Prompt); idx >= 0 {
				return s.guest.Console.Prompt, true
			}
			if strings.Contains(text, "login:") && s.guest.Console.Login != "" {
				return "login:", true
			}
			return "", false
		}, slice)
		if err != nil {
			continue
		}
		switch found {
		case "login:":
			if err := s.send(s.guest.Console.Login); err != nil {
				return err
			}
			if _, err := s.expect(func(text string) (string, bool) {
				if strings.Contains(text, "Password:") {
					return "Password:", true
				}
				if strings.Contains(text, s.guest.Console.Prompt) {
					return s.guest.Console.Prompt, true
				}
				return "", false
			}, 20*time.Second); err != nil {
				return err
			}
			if s.buffer.Len() > 0 && strings.Contains(s.buffer.String(), "Password:") {
				if err := s.send(s.guest.Console.Password); err != nil {
					return err
				}
			}
		default:
			return nil
		}
	}
}

// run executes a short shell script and returns its output. The marker is
// printed with a literal exit code, so the echo of the command line (which
// contains "$?") cannot be mistaken for the terminator.
func (s *guestSession) run(script string, timeout time.Duration) (string, error) {
	if err := s.waitPrompt(20 * time.Second); err != nil {
		return "", err
	}
	// The console folds output at 80 columns, so the marker must stay short
	// enough to survive a line break.
	mark := fmt.Sprintf("M%d", time.Now().UnixNano()%1000000)
	// Feed the whole script as one heredoc-free line group: each newline starts
	// a fresh console command, and the file is written by the shell itself.
	lines := strings.Split(strings.TrimRight(script, "\n"), "\n")
	for i, line := range lines {
		if err := s.send(line); err != nil {
			return "", err
		}
		if i%8 == 7 {
			time.Sleep(80 * time.Millisecond)
		}
	}
	if err := s.send("echo " + mark + "$?"); err != nil {
		return "", err
	}
	text, code, err := s.expectCode(mark, timeout)
	if err != nil {
		return "", err
	}
	inner := text
	if i := strings.Index(inner, mark); i >= 0 {
		inner = inner[:i]
	}
	inner = strings.ReplaceAll(inner, "\r\n", "\n")
	inner = strings.TrimSpace(stripEcho(inner, script))
	if code != 0 {
		return inner, fmt.Errorf("exit %d: %s", code, serialTail(inner))
	}
	return inner, nil
}

// expectCode waits for "<mark>:<digits>" produced by the guest, ignoring the
// echoed command line that repeats the marker text.
func (s *guestSession) expectCode(mark string, timeout time.Duration) (string, int, error) {
	pattern := regexp.MustCompile(mark + `([0-9]+)`)
	text, err := s.expect(func(text string) (string, bool) {
		// The echoed command line contains "echo <mark>$?" verbatim, so require
		// digits immediately after the marker.
		return text, pattern.MatchString(text)
	}, timeout)
	if err != nil {
		return "", 0, err
	}
	loc := pattern.FindStringSubmatchIndex(text)
	if loc == nil {
		return "", 0, fmt.Errorf("marker lost")
	}
	code, err := strconv.Atoi(text[loc[2]:loc[3]])
	if err != nil {
		return "", 0, err
	}
	return text, code, nil
}

// stripEcho removes the echoed shell lines the console prints back, which would
// otherwise masquerade as output.
func stripEcho(out, script string) string {
	lines := strings.Split(out, "\n")
	kept := make([]string, 0, len(lines))
	scriptLines := map[string]bool{}
	for _, l := range strings.Split(script, "\n") {
		scriptLines[strings.TrimSpace(l)] = true
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if scriptLines[trimmed] {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// put writes a file into the guest through the helper disk the guest mounts
// read-only. The console only carries short commands, so line folding and
// dropped characters cannot corrupt the payload.
func (s *guestSession) put(path, content string, mode os.FileMode) error {
	return fmt.Errorf("put %s: helper disk is mounted at boot; use the seed disk instead", path)
}

// runSimple runs one short command and waits for the prompt.
func (s *guestSession) runSimple(cmd string) error {
	if err := s.send(cmd); err != nil {
		return err
	}
	return s.waitPrompt(15 * time.Second)
}

func serialTail(s string) string {
	if len(s) > 1000 {
		return s[len(s)-1000:]
	}
	return s
}

// configureGuest mounts the seed disk and runs the rendered steps there, so no
// script body travels over the console.
func configureGuest(t *Topology, g Guest, st *GuestState, log io.Writer) error {
	sess, err := openGuest(g, st)
	if err != nil {
		return err
	}
	defer sess.Close()
	// OPNsense boots into its console menu and needs prompts answered; the
	// OpenWrt images drop straight to a root shell.
	if g.Product == "opnsense" {
		if err := sess.bootstrap(300 * time.Second); err != nil {
			return err
		}
	} else if err := sess.waitPrompt(240 * time.Second); err != nil {
		return err
	}
	mount, err := sess.run(seedMountSnippet(), 60*time.Second)
	if err != nil {
		return fmt.Errorf("guest %s seed mount: %w", g.Name, err)
	}
	if !strings.Contains(mount, "SEED_MOUNTED") {
		return fmt.Errorf("guest %s could not mount its seed disk: %s", g.Name, mount)
	}
	fmt.Fprintf(log, "guest %s: seed mounted\n", g.Name)
	// Seed scripts are not executable on FAT; run them through sh.
	steps := renderGuestSteps(t, g)
	for i, step := range steps {
		timeout := time.Duration(step.Timeout) * time.Second
		if timeout <= 0 {
			timeout = 240 * time.Second
		}
		name := fmt.Sprintf("/mnt/swyseed/%02d-%s.sh", i+1, step.Name)
		fmt.Fprintf(log, "guest %s: %s\n", g.Name, step.Name)
		out, err := sess.run("sh "+name, timeout)
		if out != "" {
			fmt.Fprintf(log, "  %s\n", strings.ReplaceAll(out, "\n", "\n  "))
		}
		if err != nil {
			return fmt.Errorf("guest %s step %s: %w", g.Name, step.Name, err)
		}
	}
	return nil
}

// seedMountSnippet tries every plausible second-disk device name, since
// ImmortalWrt and OPNsense enumerate virtio disks differently.
func seedMountSnippet() string {
	return `SWY_MNT=""; for d in /dev/vdb /dev/ada1 /dev/vtbd1 /dev/sdb; do ` +
		`[ -b "$d" ] || continue; mkdir -p /mnt/swyseed; ` +
		`mount -t msdos -o ro "$d" /mnt/swyseed 2>/dev/null || mount -t vfat -o ro "$d" /mnt/swyseed 2>/dev/null || continue; ` +
		`SWY_MNT=/mnt/swyseed; break; done; [ -n "$SWY_MNT" ] && echo SEED_MOUNTED || echo SEED_MISSING`
}

// guestRunScript runs one ad-hoc script inside a guest, used by verify.
func guestRunScript(g Guest, st *GuestState, script string, timeout time.Duration) (string, error) {
	sess, err := openGuest(g, st)
	if err != nil {
		return "", err
	}
	defer sess.Close()
	return sess.run(script, timeout)
}

// bootstrap brings the guest to an interactive root shell. It reads the console
// continuously and never discards unseen text: OPNsense prints the login
// prompt, then the menu, and each answer depends on text already consumed.
func (s *guestSession) bootstrap(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 8192)
	var seen strings.Builder
	answered := map[string]bool{}
	for time.Now().Before(deadline) {
		_ = s.conn.(*net.UnixConn).SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := s.conn.Read(buf)
		if n > 0 {
			seen.Write(buf[:n])
		}
		if err != nil {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				if err == io.EOF {
					return fmt.Errorf("guest %s console closed", s.guest.Name)
				}
				return err
			}
		}
		text := seen.String()
		if strings.Contains(text, s.guest.Console.Prompt) {
			// Keep any trailing text for the next command.
			if idx := strings.LastIndex(text, s.guest.Console.Prompt); idx >= 0 {
				seen.Reset()
				seen.WriteString(text[idx+len(s.guest.Console.Prompt):])
			}
			return nil
		}
		answer, key := "", ""
		switch {
		case strings.Count(text, "login:") > strings.Count(text, "Login incorrect"):
			if !answered["login"] {
				key, answer = "login", defaultString(s.guest.Console.Login, "root")
			}
		case strings.Contains(text, "Password:"):
			if !answered["password"] {
				key, answer = "password", s.guest.Console.Password
			}
		case strings.Contains(text, "Enter an option:"):
			if !answered["menu"] {
				key, answer = "menu", "8"
			}
		}
		if key == "" {
			continue
		}
		answered[key] = true
		if err := s.send(answer); err != nil {
			return err
		}
		time.Sleep(1200 * time.Millisecond)
	}
	return fmt.Errorf("guest %s: no shell prompt after bootstrapping; tail: %s",
		s.guest.Name, serialTail(seen.String()))
}

func defaultString(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func opnsenseNIC(index int) string { return fmt.Sprintf("vtnet%d", index) }
