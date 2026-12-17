package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// probeEvent records one connection that did not reach its expected exit.
type probeEvent struct {
	AtMillis int64  `json:"atMillis"`
	Target   string `json:"target"`
	Got      string `json:"got,omitempty"`
	Error    string `json:"error,omitempty"`
}

type targetResult struct {
	Name     string         `json:"name"`
	Address  string         `json:"address"`
	Expected string         `json:"expected"`
	Attempts int            `json:"attempts"`
	Correct  int            `json:"correct"`
	Leaked   int            `json:"leaked"`
	Failed   int            `json:"failed"`
	Wrong    map[string]int `json:"wrongIdentities,omitempty"`
}

type probeReport struct {
	Started  time.Time      `json:"started"`
	Duration string         `json:"duration"`
	Attempts int            `json:"attempts"`
	Correct  int            `json:"correct"`
	Leaked   int            `json:"leaked"`
	Failed   int            `json:"failed"`
	Targets  []targetResult `json:"targets"`
	Events   []probeEvent   `json:"events,omitempty"`
}

// probe dials every target in a loop and checks the identity each exit echoes.
// A leak is a connection that completed at an exit other than the expected
// one; a failure is a connection that did not complete (a drop, not a leak).
func probe(port string, duration time.Duration, workers int, interval, dialTimeout time.Duration, targets []probeTarget, out *os.File) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	start := time.Now()
	var mu sync.Mutex
	results := make([]targetResult, len(targets))
	for i, t := range targets {
		results[i] = targetResult{Name: t.Name, Address: t.Address, Expected: t.Expected, Wrong: map[string]int{}}
	}
	var events []probeEvent
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			for i := offset; ctx.Err() == nil; i++ {
				idx := i % len(targets)
				identity, err := dialIdentity(ctx, net.JoinHostPort(targets[idx].Address, port), dialTimeout)
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				r := &results[idx]
				r.Attempts++
				switch {
				case err != nil:
					r.Failed++
					if len(events) < 400 {
						events = append(events, probeEvent{time.Since(start).Milliseconds(), r.Name, "", err.Error()})
					}
				case identity == r.Expected:
					r.Correct++
				default:
					r.Leaked++
					r.Wrong[identity]++
					if len(events) < 400 {
						events = append(events, probeEvent{time.Since(start).Milliseconds(), r.Name, identity, ""})
					}
				}
				mu.Unlock()
				time.Sleep(interval)
			}
		}(w)
	}
	wg.Wait()
	rep := probeReport{Started: start.UTC(), Duration: time.Since(start).Round(time.Millisecond).String(), Targets: results, Events: events}
	for i := range rep.Targets {
		rep.Attempts += rep.Targets[i].Attempts
		rep.Correct += rep.Targets[i].Correct
		rep.Leaked += rep.Targets[i].Leaked
		rep.Failed += rep.Targets[i].Failed
		if len(rep.Targets[i].Wrong) == 0 {
			rep.Targets[i].Wrong = nil
		}
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

func dialIdentity(ctx context.Context, address string, timeout time.Duration) (string, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func parseSizes(flags map[string]string) (listSizes, error) {
	s := fullSizes
	for key, dst := range map[string]*int{"chn": &s.Chn, "steam": &s.Steam, "apple": &s.Apple, "ak": &s.AK, "stun": &s.Stun} {
		if v, ok := flags[key]; ok {
			if _, err := fmt.Sscanf(v, "%d", dst); err != nil || *dst < 1 || *dst > 30000 {
				return s, fmt.Errorf("invalid --%s %q", key, v)
			}
		}
	}
	return s, nil
}

// sendFile serves one file to the first connection and exits. The guests' nc
// can only dial out, so the host offers the tool and the guest pulls it.
func sendFile(listen, path string) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Minute))
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(conn, f)
	return err
}
