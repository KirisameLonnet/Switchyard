//go:build linux

package openwrt

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMosDNSRuntimeProofRequiresOnePinnedService(t *testing.T) {
	const instance = `{"pid":123,"running":true,"command":["/usr/bin/mosdns","start","-c","/etc/mosdns/config_custom.yaml","-d","/etc/mosdns"]}`
	service := `{"mosdns":{"instances":{"mosdns":` + instance + `}}}`
	process, config, err := parseMosDNSService([]byte(service))
	if err != nil || process.PID != 123 || config != "config_custom.yaml" {
		t.Fatalf("could not identify running resolver: %v %s %v", process, config, err)
	}
	for _, raw := range []string{
		strings.Replace(service, "true", "false", 1),
		strings.Replace(service, "/etc/mosdns/config_custom.yaml", "/tmp/config.yaml", 1),
		strings.Replace(service, "/etc/mosdns/config_custom.yaml", "/etc/mosdns/../config.yaml", 1),
		`{"mosdns":{"instances":{"mosdns":` + instance + `,"other":` + instance + `}}}`,
	} {
		if _, _, err := parseMosDNSService([]byte(raw)); err == nil {
			t.Fatalf("accepted ambiguous resolver configuration: %s", raw)
		}
	}

	stat, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getpid()) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	_, start, err := mosDNSProcessStarted(stat)
	if err != nil || start.IsZero() || start.After(time.Now()) {
		t.Fatalf("could not verify current process start: %s %v", start, err)
	}
}
