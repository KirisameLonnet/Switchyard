package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type sample struct {
	At            string              `json:"at"`
	Load          []float64           `json:"load"`
	CPUCount      int                 `json:"cpuCount"`
	RunnableTasks string              `json:"runnableTasks"`
	QEMU          int                 `json:"qemu"`
	Pressure      map[string][]string `json:"pressure"`
	VM            map[string]int64    `json:"vm"`
	MemoryKiB     map[string]int64    `json:"memoryKiB"`
}

var (
	vmFields  = map[string]struct{}{"pswpin": {}, "pswpout": {}, "pgmajfault": {}}
	memFields = map[string]struct{}{"MemAvailable": {}, "SwapFree": {}}
)

func collectSample(procRoot string, now time.Time) (sample, error) {
	loadRaw, err := os.ReadFile(filepath.Join(procRoot, "loadavg"))
	if err != nil {
		return sample{}, err
	}
	loadFields := strings.Fields(string(loadRaw))
	if len(loadFields) < 4 {
		return sample{}, fmt.Errorf("unexpected loadavg format")
	}
	load := make([]float64, 3)
	for i := range 3 {
		v, err := strconv.ParseFloat(loadFields[i], 64)
		if err != nil {
			return sample{}, err
		}
		load[i] = v
	}

	pressure := make(map[string][]string, 3)
	for _, kind := range []string{"cpu", "io", "memory"} {
		raw, err := os.ReadFile(filepath.Join(procRoot, "pressure", kind))
		if err != nil {
			return sample{}, err
		}
		pressure[kind] = splitLines(string(raw))
	}

	vmRaw, err := os.ReadFile(filepath.Join(procRoot, "vmstat"))
	if err != nil {
		return sample{}, err
	}
	vm := make(map[string]int64, len(vmFields))
	for _, line := range splitLines(string(vmRaw)) {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		if _, ok := vmFields[parts[0]]; !ok {
			continue
		}
		v, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return sample{}, err
		}
		vm[parts[0]] = v
	}

	memRaw, err := os.ReadFile(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return sample{}, err
	}
	mem := make(map[string]int64, len(memFields))
	for _, line := range splitLines(string(memRaw)) {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		key := strings.TrimSuffix(parts[0], ":")
		if _, ok := memFields[key]; !ok {
			continue
		}
		v, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return sample{}, err
		}
		mem[key] = v
	}

	qemu, err := countComm(procRoot, "qemu-system-x86")
	if err != nil {
		return sample{}, err
	}

	return sample{
		At:            now.UTC().Format(time.RFC3339Nano),
		Load:          load,
		CPUCount:      runtime.NumCPU(),
		RunnableTasks: loadFields[3],
		QEMU:          qemu,
		Pressure:      pressure,
		VM:            vm,
		MemoryKiB:     mem,
	}, nil
}

func countComm(procRoot, target string) (int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, entry := range entries {
		if !entry.IsDir() || !isDigits(entry.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "comm"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(raw)) == target {
			count++
		}
	}
	return count, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func splitLines(raw string) []string {
	trimmed := strings.TrimRight(raw, "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func run(ctx context.Context, procRoot string, interval time.Duration, once bool, out io.Writer) error {
	enc := json.NewEncoder(out)
	emit := func() error {
		row, err := collectSample(procRoot, time.Now())
		if err != nil {
			return err
		}
		return enc.Encode(row)
	}
	if err := emit(); err != nil {
		return err
	}
	if once {
		return nil
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := emit(); err != nil {
				return err
			}
		case <-ctx.Done():
			return nil
		}
	}
}

func main() {
	procRoot := flag.String("proc", "/proc", "procfs root directory")
	interval := flag.Duration("interval", 5*time.Second, "sampling interval")
	once := flag.Bool("once", false, "emit one sample and exit")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *procRoot, *interval, *once, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
