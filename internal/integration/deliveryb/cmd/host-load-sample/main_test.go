package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCollectSampleAndRunOnce(t *testing.T) {
	proc := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(proc, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("loadavg", "1.25 0.80 0.55 2/412 9999\n")
	mustWrite("pressure/cpu", "some avg10=0.10 avg60=0.05 avg300=0.01 total=1234\n")
	mustWrite("pressure/io", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	mustWrite("pressure/memory", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	mustWrite("vmstat", "nr_free_pages 100\npswpin 3\npswpout 7\npgmajfault 42\n")
	mustWrite("meminfo", "MemTotal:       32768000 kB\nMemAvailable:   16384000 kB\nSwapFree:        4096000 kB\n")
	mustWrite("101/comm", "qemu-system-x86\n")
	mustWrite("102/comm", "qemu-system-x86\n")
	mustWrite("103/comm", "etcd\n")
	mustWrite("notapid/comm", "qemu-system-x86\n")

	var buf bytes.Buffer
	if err := run(context.Background(), proc, time.Second, true, &buf); err != nil {
		t.Fatalf("run failed: %v", err)
	}

	var got sample
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("invalid json: %v\nraw=%s", err, buf.String())
	}
	if len(got.Load) != 3 || got.Load[0] != 1.25 || got.Load[1] != 0.80 || got.Load[2] != 0.55 {
		t.Fatalf("unexpected load: %+v", got.Load)
	}
	if got.RunnableTasks != "2/412" {
		t.Fatalf("unexpected runnableTasks: %q", got.RunnableTasks)
	}
	if got.QEMU != 2 {
		t.Fatalf("expected 2 qemu processes, got %d", got.QEMU)
	}
	if got.VM["pswpin"] != 3 || got.VM["pswpout"] != 7 || got.VM["pgmajfault"] != 42 {
		t.Fatalf("unexpected vm stats: %+v", got.VM)
	}
	if got.MemoryKiB["MemAvailable"] != 16384000 || got.MemoryKiB["SwapFree"] != 4096000 {
		t.Fatalf("unexpected memoryKiB: %+v", got.MemoryKiB)
	}
	if len(got.Pressure["io"]) != 2 {
		t.Fatalf("unexpected io pressure lines: %+v", got.Pressure["io"])
	}
}
